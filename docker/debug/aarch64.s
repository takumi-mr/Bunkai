.text
.global _start
_start:
    adr x0, counter
    mov w1, #0
loop:
    add w1, w1, #1
    str w1, [x0]
    b loop
.org 0x18
counter:
    .word 0
.org 0x40
.ascii "BunkaiDebug"
