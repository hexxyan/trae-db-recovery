#include <ctype.h>
#include <errno.h>
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHUNK_SIZE (4 * 1024 * 1024)
#define OVERLAP 128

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
    printf("candidate_key=%s address=0x%llx\n", key,
           (unsigned long long)(base + offset));
    fflush(stdout);

  next_offset:
    continue;
  }
}

int main(int argc, char **argv) {
  if (argc != 3 || strlen(argv[2]) != 32) {
    fprintf(stderr, "usage: %s <pid> <database-salt-hex>\n", argv[0]);
    return 2;
  }

  char *end = NULL;
  errno = 0;
  long parsed_pid = strtol(argv[1], &end, 10);
  if (errno || !end || *end || parsed_pid <= 0) {
    fprintf(stderr, "invalid pid: %s\n", argv[1]);
    return 2;
  }

  mach_port_t task = MACH_PORT_NULL;
  kern_return_t result = task_for_pid(mach_task_self(), (int)parsed_pid, &task);
  if (result != KERN_SUCCESS) {
    fprintf(stderr, "task_for_pid failed: %s\n", mach_error_string(result));
    return 1;
  }

  unsigned char *buffer = malloc(CHUNK_SIZE + OVERLAP);
  if (!buffer) {
    fprintf(stderr, "could not allocate scan buffer\n");
    mach_port_deallocate(mach_task_self(), task);
    return 1;
  }

  vm_address_t address = 0;
  size_t regions = 0;
  size_t scanned = 0;
  while (1) {
    vm_size_t region_size = 0;
    vm_region_basic_info_data_64_t info = {0};
    mach_msg_type_number_t info_count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object_name = MACH_PORT_NULL;
    result = vm_region_64(task, &address, &region_size, VM_REGION_BASIC_INFO_64,
                          (vm_region_info_t)&info, &info_count, &object_name);
    if (object_name != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), object_name);
    if (result == KERN_INVALID_ADDRESS) break;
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
      result = vm_read_overwrite(task, cursor, wanted,
                                 (vm_address_t)(buffer + overlap), &received);
      if (result == KERN_SUCCESS && received > 0) {
        scan_buffer(buffer, overlap + received, cursor - overlap, argv[2]);
        overlap = overlap + received < OVERLAP ? overlap + received : OVERLAP;
        memmove(buffer, buffer + received, overlap);
        scanned += received;
      } else {
        overlap = 0;
      }
      cursor += wanted;
    }
    regions++;
  }

  fprintf(stderr, "scanned_bytes=%zu regions=%zu\n", scanned, regions);
  free(buffer);
  mach_port_deallocate(mach_task_self(), task);
  return 0;
}
