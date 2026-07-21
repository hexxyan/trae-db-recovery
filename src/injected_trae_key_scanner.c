#include <ctype.h>
#include <CommonCrypto/CommonHMAC.h>
#include <CommonCrypto/CommonKeyDerivation.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHUNK_SIZE (4 * 1024 * 1024)
#define OVERLAP 128
#define DB_PAGE_SIZE 4096

static unsigned char page_one[DB_PAGE_SIZE];
static int page_one_loaded = 0;

static int is_hex_byte(unsigned char value) {
  return (value >= '0' && value <= '9') ||
         (value >= 'a' && value <= 'f') ||
         (value >= 'A' && value <= 'F');
}

static int hex_equals(const unsigned char *actual, const char *expected, size_t length) {
  for (size_t index = 0; index < length; index++) {
    if (tolower(actual[index]) != tolower((unsigned char)expected[index])) return 0;
  }
  return 1;
}

static void append_candidate(const char *key, vm_address_t address) {
  const char *result_path = getenv("TRAE_RECOVERY_RESULT");
  if (!result_path || !*result_path) return;

  int file = open(result_path, O_WRONLY | O_APPEND | O_CREAT, 0600);
  if (file < 0) return;
  dprintf(file, "pid=%d candidate_key=%s address=0x%llx\n", getpid(), key,
          (unsigned long long)address);
  close(file);
}

static int load_page_one(void) {
  const char *database_path = getenv("DB_PATH");
  if (!database_path || !*database_path) return 0;

  FILE *database = fopen(database_path, "rb");
  if (!database) return 0;
  size_t read = fread(page_one, 1, sizeof(page_one), database);
  fclose(database);
  page_one_loaded = read == sizeof(page_one);
  return page_one_loaded;
}

static int hex_value(unsigned char value) {
  if (value >= '0' && value <= '9') return value - '0';
  if (value >= 'a' && value <= 'f') return value - 'a' + 10;
  if (value >= 'A' && value <= 'F') return value - 'A' + 10;
  return -1;
}

static int verify_candidate(const unsigned char *hex) {
  unsigned char key[32];
  for (size_t index = 0; index < sizeof(key); index++) {
    int high = hex_value(hex[index * 2]);
    int low = hex_value(hex[index * 2 + 1]);
    if (high < 0 || low < 0) return 0;
    key[index] = (unsigned char)((high << 4) | low);
  }

  unsigned char mac_salt[16];
  for (size_t index = 0; index < sizeof(mac_salt); index++) {
    mac_salt[index] = page_one[index] ^ 0x3a;
  }

  unsigned char mac_key[32];
  if (CCKeyDerivationPBKDF(kCCPBKDF2, (const char *)key, sizeof(key), mac_salt,
                           sizeof(mac_salt), kCCPRFHmacAlgSHA512, 2, mac_key,
                           sizeof(mac_key)) != 0) {
    return 0;
  }

  unsigned char digest[CC_SHA512_DIGEST_LENGTH];
  uint32_t page_number = 1;
  CCHmacContext context;
  CCHmacInit(&context, kCCHmacAlgSHA512, mac_key, sizeof(mac_key));
  CCHmacUpdate(&context, page_one + 16, 4016);
  CCHmacUpdate(&context, &page_number, sizeof(page_number));
  CCHmacFinal(&context, digest);
  return memcmp(digest, page_one + 4032, sizeof(digest)) == 0;
}

static void append_status(void) {
  const char *result_path = getenv("TRAE_RECOVERY_RESULT");
  if (!result_path || !*result_path) return;

  int file = open(result_path, O_WRONLY | O_APPEND | O_CREAT, 0600);
  if (file < 0) return;
  dprintf(file, "pid=%d scanner_started\n", getpid());
  close(file);
}

static void scan_buffer(const unsigned char *buffer, size_t length, vm_address_t base,
                        const char *salt) {
  for (size_t offset = 0; offset + 99 <= length; offset++) {
    if (buffer[offset] != 'x' || buffer[offset + 1] != '\'') continue;

    const unsigned char *hex = buffer + offset + 2;
    for (size_t index = 0; index < 96; index++) {
      if (!is_hex_byte(hex[index])) goto next_offset;
    }
    if (hex[96] != '\'' || !hex_equals(hex + 64, salt, 32)) goto next_offset;

    char key[65] = {0};
    memcpy(key, hex, 64);
    append_candidate(key, base + offset);

  next_offset:
    continue;
  }

  for (size_t offset = 0; offset + 64 <= length; offset++) {
    if (offset > 0 && is_hex_byte(buffer[offset - 1])) continue;
    if (offset + 64 < length && is_hex_byte(buffer[offset + 64])) continue;
    for (size_t index = 0; index < 64; index++) {
      if (!is_hex_byte(buffer[offset + index])) goto next_bare_offset;
    }
    if (verify_candidate(buffer + offset)) {
      char key[65] = {0};
      memcpy(key, buffer + offset, 64);
      append_candidate(key, base + offset);
    }

  next_bare_offset:
    continue;
  }
}

static void scan_self(const char *salt) {
  unsigned char *buffer = malloc(CHUNK_SIZE + OVERLAP);
  if (!buffer) return;

  vm_address_t address = 0;
  while (1) {
    vm_size_t region_size = 0;
    vm_region_basic_info_data_64_t info = {0};
    mach_msg_type_number_t info_count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object_name = MACH_PORT_NULL;
    kern_return_t result = vm_region_64(mach_task_self(), &address, &region_size,
                                        VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info,
                                        &info_count, &object_name);
    if (object_name != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), object_name);
    if (result != KERN_SUCCESS) break;

    vm_address_t region_start = address;
    vm_address_t region_end = region_start + region_size;
    address = region_end;
    if (!(info.protection & VM_PROT_READ) || region_size == 0) continue;

    size_t overlap = 0;
    for (vm_address_t cursor = region_start; cursor < region_end;) {
      vm_size_t remaining = region_end - cursor;
      vm_size_t wanted = remaining > CHUNK_SIZE ? CHUNK_SIZE : remaining;
      vm_size_t received = 0;
      result = vm_read_overwrite(mach_task_self(), cursor, wanted,
                                 (vm_address_t)(buffer + overlap), &received);
      if (result == KERN_SUCCESS && received > 0) {
        scan_buffer(buffer, overlap + received, cursor - overlap, salt);
        overlap = overlap + received < OVERLAP ? overlap + received : OVERLAP;
        memmove(buffer, buffer + received, overlap);
      } else {
        overlap = 0;
      }
      cursor += wanted;
    }
  }

  free(buffer);
}

static void *scan_thread(void *unused) {
  (void)unused;
  const char *salt = getenv("TRAE_RECOVERY_SALT");
  if (!salt || strlen(salt) != 32 || !page_one_loaded) return NULL;

  for (int attempt = 0; attempt < 4; attempt++) {
    usleep(600000);
    scan_self(salt);
  }
  return NULL;
}

__attribute__((constructor)) static void start_scanner(void) {
  if (!getenv("DB_PATH")) return;
  if (!load_page_one()) return;
  append_status();
  pthread_t thread;
  if (pthread_create(&thread, NULL, scan_thread, NULL) == 0) pthread_detach(thread);
}
