SECTIONS {
    .mips16_room_before ALIGN(0x10000) (NOLOAD) : { mips16_room_before = .; . += 0x20000; }
} INSERT BEFORE .text;

SECTIONS {
    . = ALIGN(0x1000);
    mips16_room_after = .;
    . += 0x20000;
} INSERT AFTER .text;
