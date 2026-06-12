KERNEL_SRC ?= /lib/modules/$(shell uname -r)/build

obj-m += hidepid.o

all:
	@echo "Building module against kernel source: $(KERNEL_SRC)"
	$(MAKE) -C $(KERNEL_SRC) M=$(PWD) modules

clean:
	$(MAKE) -C $(KERNEL_SRC) M=$(PWD) clean