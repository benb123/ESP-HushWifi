/* QEMU's mps2-an385 board: 4MB for the program, 4MB of RAM */
MEMORY { rom (rx) : ORIGIN = 0, LENGTH = 4M
         ram (rwx) : ORIGIN = 0x20000000, LENGTH = 4M }
ENTRY(reset)
SECTIONS {
    .text : { KEEP(*(.vectors)) *(.text*) *(.rodata*) . = ALIGN(4); } > rom
    .ARM.exidx : { *(.ARM.exidx*) } > rom
    .data : { _data = .; *(.data*) . = ALIGN(4); _edata = .; } > ram AT > rom
    _load = LOADADDR(.data);
    .bss : { _bss = .; *(.bss*) *(COMMON) . = ALIGN(4); _ebss = .; end = .; } > ram
    _top = ORIGIN(ram) + LENGTH(ram);
}
