.text
.global _start
_start:
    la t0, counter
    li t1, 0
loop:
    addi t1, t1, 1
    sw t1, 0(t0)
    j loop
.balign 4
counter:
    .word 0
.org 0x40
.ascii "BunkaiDebug"
