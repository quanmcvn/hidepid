# Hidepid

Hidepid is a Linux kernel module for Linux 6.9+ (x86/64) that hides process based on pid/comm

## Feature

- Hide process from ps/top like program by hooking `getdents()` and `getdents64()` to not show the hidden pid while listing `/proc`. That means `ls` will also not see when `ls /proc`. The task is still there, though, and can be listed directly if the pid was known before hand (i.e. `ls /proc/<pid>`). 
- Comes with usermode program that uses general netlink to communicate with the module

## Install 

To compile kernel module:
```bash
cd driver/hidepid
make
```

To compile user mode program, you need `libnl-3` and `libnl-genl-3`.

```bash
cd user
make
```

## Usage

For the user mode program, it accepts command `{hide,show}_{pid,comm} <pid/comm>`, and `quit`. e.g. `hide_pid 1234`, `hide_comm asdf`, `show_pid 2345`, `show_comm asdf2`. `show` commands will remove previously hidden by `hide` command. If there is no such pid or comm hidden previously, it won't do anything.