#include <ctype.h>
#include <CommonCrypto/CommonHMAC.h>
#include <CommonCrypto/CommonKeyDerivation.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DB_PAGE_SIZE 4096
#define CHUNK_SIZE (4 * 1024 * 1024)
#define OVERLAP 128

static unsigned char page_one[DB_PAGE_SIZE];
static int output_file = -1;
static int found_key = 0;

static int is_hex_byte(unsigned char value) {
  return (value >= '0' && value <= '9') ||
         (value >= 'a' && value <= 'f') ||
         (value >= 'A' && value <= 'F');
}

static int hex_value(unsigned char value) {
  if (value >= '0' && value <= '9') return value - '0';
  if (value >= 'a' && value <= 'f') return value - 'a' + 10;
  if (value >= 'A' && value <= 'F') return value - 'A' + 10;
  return -1;
}

static int verify_key(const unsigned char *hex) {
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

static void save_key(const unsigned char *hex, vm_address_t address) {
  if (found_key) return;
  char key[65] = {0};
  memcpy(key, hex, 64);
  dprintf(output_file,
          "{\n  \"enc_key\": \"%s\",\n  \"address\": \"0x%llx\",\n"
          "  \"source\": \"macOS Trae process memory; HMAC-SHA512 verified\"\n}\n",
          key, (unsigned long long)address);
  fsync(output_file);
  found_key = 1;
}

static void scan_buffer(const unsigned char *buffer, size_t length, vm_address_t base) {
  for (size_t offset = 0; !found_key && offset + 64 <= length; offset++) {
    if (offset > 0 && is_hex_byte(buffer[offset - 1])) continue;
    if (offset + 64 < length && is_hex_byte(buffer[offset + 64])) continue;
    for (size_t index = 0; index < 64; index++) {
      if (!is_hex_byte(buffer[offset + index])) goto next_candidate;
    }
    if (verify_key(buffer + offset)) save_key(buffer + offset, base + offset);

  next_candidate:
    continue;
  }
}

static int load_database_page(const char *path) {
  FILE *database = fopen(path, "rb");
  if (!database) return 0;
  size_t read = fread(page_one, 1, sizeof(page_one), database);
  fclose(database);
  return read == sizeof(page_one);
}

static int prepare_output(const char *path) {
  output_file = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (output_file < 0) return 0;

  const char *uid_text = getenv("SUDO_UID");
  const char *gid_text = getenv("SUDO_GID");
  if (uid_text && gid_text) {
    char *end = NULL;
    unsigned long uid = strtoul(uid_text, &end, 10);
    if (end && *end == '\0') {
      end = NULL;
      unsigned long gid = strtoul(gid_text, &end, 10);
      if (end && *end == '\0') fchown(output_file, (uid_t)uid, (gid_t)gid);
    }
  }
  return 1;
}

int main(int argc, char **argv) {
  if (argc != 4) {
    fprintf(stderr, "usage: %s <trae-ai-pid> <database.db> <output-key.json>\n", argv[0]);
    return 2;
  }
  if (!load_database_page(argv[2])) {
    fprintf(stderr, "could not read database page one: %s\n", argv[2]);
    return 1;
  }
  if (!prepare_output(argv[3])) {
    fprintf(stderr, "could not create output file %s: %s\n", argv[3], strerror(errno));
    return 1;
  }

  char *end = NULL;
  long parsed_pid = strtol(argv[1], &end, 10);
  if (!end || *end || parsed_pid <= 0) {
    fprintf(stderr, "invalid pid: %s\n", argv[1]);
    close(output_file);
    return 2;
  }

  mach_port_t task = MACH_PORT_NULL;
  kern_return_t result = task_for_pid(mach_task_self(), (int)parsed_pid, &task);
  if (result != KERN_SUCCESS) {
    fprintf(stderr, "task_for_pid failed: %s\n", mach_error_string(result));
    close(output_file);
    return 1;
  }

  unsigned char *buffer = malloc(CHUNK_SIZE + OVERLAP);
  if (!buffer) {
    fprintf(stderr, "could not allocate scan buffer\n");
    mach_port_deallocate(mach_task_self(), task);
    close(output_file);
    return 1;
  }

  vm_address_t address = 0;
  size_t scanned = 0;
  while (!found_key) {
    vm_size_t region_size = 0;
    vm_region_basic_info_data_64_t info = {0};
    mach_msg_type_number_t info_count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object_name = MACH_PORT_NULL;
    result = vm_region_64(task, &address, &region_size, VM_REGION_BASIC_INFO_64,
                          (vm_region_info_t)&info, &info_count, &object_name);
    if (object_name != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), object_name);
    if (result != KERN_SUCCESS) break;

    vm_address_t region_start = address;
    vm_address_t region_end = region_start + region_size;
    address = region_end;
    if (!(info.protection & VM_PROT_READ) || region_size == 0) continue;

    size_t overlap = 0;
    for (vm_address_t cursor = region_start; cursor < region_end && !found_key;) {
      vm_size_t remaining = region_end - cursor;
      vm_size_t wanted = remaining > CHUNK_SIZE ? CHUNK_SIZE : remaining;
      vm_size_t received = 0;
      result = vm_read_overwrite(task, cursor, wanted,
                                 (vm_address_t)(buffer + overlap), &received);
      if (result == KERN_SUCCESS && received > 0) {
        scan_buffer(buffer, overlap + received, cursor - overlap);
        overlap = overlap + received < OVERLAP ? overlap + received : OVERLAP;
        memmove(buffer, buffer + received, overlap);
        scanned += received;
      } else {
        overlap = 0;
      }
      cursor += wanted;
    }
  }

  free(buffer);
  mach_port_deallocate(mach_task_self(), task);
  close(output_file);
  if (!found_key) {
    unlink(argv[3]);
    fprintf(stderr, "no HMAC-verified SQLCipher key found after scanning %zu bytes\n", scanned);
    return 3;
  }
  printf("verified key saved to %s\n", argv[3]);
  return 0;
}
