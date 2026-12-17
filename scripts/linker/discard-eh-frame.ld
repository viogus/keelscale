/* Discard unused DWARF unwind tables in release linux-musl and freebsd panic=abort builds
 * while preserving crtbegin/crtend's minimal sentinel section referenced by crtbeginT.o. */
SECTIONS {
  /DISCARD/ : {
    *(EXCLUDE_FILE(*crtbegin*.o *crtend*.o) .eh_frame)
    *(EXCLUDE_FILE(*crtbegin*.o *crtend*.o) .eh_frame.*)
    *(.eh_frame_hdr)
    *(.gcc_except_table)
    *(.gcc_except_table.*)
  }
}
INSERT AFTER .rodata;
