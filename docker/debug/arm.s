.syntax unified
.cpu cortex-m3
.thumb
.text
.word 0x20004000
.word _start
.global _start
.thumb_func
_start:
    ldr r0, =0x20000000
    movs r1, #0
loop:
    adds r1, #1
    str r1, [r0]
    b loop
.ltorg
.org 0x40
.ascii "BunkaiDebug"
