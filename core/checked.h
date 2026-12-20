/* Adapted for WSL for Mac. Extracted arithmetic and PHDR helpers,
 * renamed wire type. Upstream proofs have not been rerun.
 * Copyright 2026 elfuse contributors
 * Copyright 2025 Moritz Angermann, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
/* a + b, or 0 when the sum does not fit in 64 bits.
 *
 * ELF address fields are unconstrained uint64_t, so the addresses derived from
 * them (segment end, program header GPA) can only be formed with the carry
 * checked. Saturating to UINT64_MAX instead is worse than rejecting: every
 * consumer adds a load base to the result, so the clamp only relocates the wrap
 * into the consumer, where the bound check it defeats reads "elf_end >
 * guest_size" and silently passes.
 */
/*@
  requires \valid(sum);
  assigns *sum;
  ensures \result != 0 ==> *sum == a + b;
 */
static bool elf_add_no_wrap(uint64_t a, uint64_t b, uint64_t *sum)
{
    if (a > UINT64_MAX - b)
        return false;

    *sum = a + b;
    return true;
}

/* Size of the program header table in bytes, or 0 when the header geometry is
 * unusable. Rejects an empty table, an entry stride too small to hold a program
 * header, and a total past the kernel's 64KiB cap.
 */
/*@
  requires \valid(total);
  assigns *total;
  ensures \result != 0 ==> *total == (size_t) phnum * phentsize;
  ensures \result != 0 ==> phentsize >= sizeof(ws_ph);
  ensures \result != 0 ==> 0 < *total <= ELF_PHDR_TABLE_MAX;
 */
static bool elf_phdr_table_bytes(uint16_t phnum,
                                 uint16_t phentsize,
                                 size_t *total)
{
    if (phnum == 0 || phentsize < sizeof(ws_ph))
        return false;

    size_t bytes = (size_t) phnum * phentsize;
    if (bytes > ELF_PHDR_TABLE_MAX)
        return false;

    *total = bytes;
    return true;
}

/* Copy program header idx out of a buffer of buflen bytes.
 *
 * Returns 0 when the entry does not lie wholly inside the buffer.
 *
 * The contract below constrains the copy's SAFETY (the source range lies in the
 * buffer), not its correctness (that *out holds those bytes). Stating the
 * latter was tried and does not work: an ensures over ((char *) out)[k] is
 * discharged vacuously, because WP's memory model does not relate byte-level
 * access through a cast to the struct's typed contents. Verified by mutation:
 * with the byte-equality postcondition in place, replacing this memcpy with
 * memset(out, 0, sizeof(*out)) still proved every obligation. Do not restate it
 * without re-running that mutation.
 */
/*@
  requires \valid_read(buf + (0 .. buflen - 1));
  requires \valid(out);
  requires \separated(out, buf + (0 .. buflen - 1));
  requires phentsize >= sizeof(ws_ph);
  assigns *out;
  ensures \result != 0 ==>
            (size_t) idx * phentsize + sizeof(ws_ph) <= buflen;
 */
static bool elf_phdr_fetch(const uint8_t *buf,
                           size_t buflen,
                           uint16_t idx,
                           uint16_t phentsize,
                           ws_ph *out)
{
    size_t off = (size_t) idx * phentsize;
    if (off > buflen || buflen - off < sizeof(*out))
        return false;

    /* memcpy rather than an aliased struct pointer: e_phentsize is attacker
     * controlled and need not be a multiple of the program header alignment, so
     * buf + off is not guaranteed to be suitably aligned.
     */
    memcpy(out, buf + off, sizeof(*out));
    return true;
}

/* Guest VA of the program header table, given one PT_LOAD's file range.
 *
 * Linux derives AT_PHDR from the PT_LOAD whose file data contains e_phoff
 * (fs/binfmt_elf.c), not from the lowest mapped address. The two agree for the
 * usual layout where the first PT_LOAD maps from file offset 0, and diverge
 * otherwise.
 *
 * Returns 0 unless the whole table lies inside this segment's file data, which
 * Returns 0 unless the whole table lies inside this segment's file data. Linux
 * only requires e_phoff itself to be inside a PT_LOAD, but Linux keeps the
 * headers reachable through the file mapping; elfuse dropped the separate phdr
 * copy, so a table spanning two PT_LOADs would only stay readable if those
 * segments happened to be adjacent in guest VA, which nothing checks. Requiring
 * one segment to hold it all is what makes the no-copy scheme sound.
 */
/*@
  requires \valid(gpa_out);
  assigns *gpa_out;
  ensures \result != 0 ==> p_offset <= phoff;
  ensures \result != 0 ==> phoff + total <= p_offset + p_filesz;
  ensures \result != 0 ==> *gpa_out == p_vaddr + (phoff - p_offset);
 */
static bool elf_phdr_gpa_in_segment(uint64_t phoff,
                                    size_t total,
                                    uint64_t p_offset,
                                    uint64_t p_filesz,
                                    uint64_t p_vaddr,
                                    uint64_t *gpa_out)
{
    if (phoff < p_offset)
        return false;

    uint64_t rel = phoff - p_offset;
    if (rel > p_filesz || p_filesz - rel < total)
        return false;

    return elf_add_no_wrap(p_vaddr, rel, gpa_out);
}

