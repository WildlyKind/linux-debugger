# prog: fact
break main
run
x counter 4
write counter 2a 0 0 0
x counter 4
setreg rax 0x1234
reg rax
continue
