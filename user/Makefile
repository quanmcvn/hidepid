all: usermode asdf

usermode: usermode.c
	gcc usermode.c -o usermode \
    -static \
    -I/usr/include/libnl3 \
    -L/usr/lib/x86_64-linux-gnu \
    -I../driver/hidepid \
    -lnl-genl-3 -lnl-3 \
    -lpthread -lm -ldl

asdf: asdf.c
	gcc -static asdf.c -o asdf