KERNEL_SRC ?= /home/quannh78/Desktop/Code/project/kernel-lab/linux

obj-m += hidepid.o

all:
	@echo "Building module against kernel source: $(KERNEL_SRC)"
	$(MAKE) -C $(KERNEL_SRC) M=$(PWD) modules

clean:
	$(MAKE) -C $(KERNEL_SRC) M=$(PWD) clean