// Code generated from /usr/include/x86_64-linux-gnu/asm/unistd_64.h; DO NOT EDIT.
//
// seccompAllowedSyscalls is the x86_64 syscall allowlist installed by the
// P11 rootless inner helper just before exec. Anything not listed returns
// EPERM. Dangerous syscalls are omitted from the source header list:
// socket(41), clone(56), ptrace(101), pivot_root(155), adjtimex(159), chroot(161), acct(163), settimeofday(164), mount(165), umount2(166), swapon(167), swapoff(168), reboot(169), sethostname(170), setdomainname(171), init_module(175), delete_module(176), quotactl(179), clock_settime(227), kexec_load(246), add_key(248), request_key(249), keyctl(250), unshare(272), perf_event_open(298), name_to_handle_at(303), open_by_handle_at(304), clock_adjtime(305), setns(308), process_vm_readv(310), process_vm_writev(311), kcmp(312), finit_module(313), seccomp(317), kexec_file_load(320), bpf(321), userfaultfd(323), io_uring_setup(425), io_uring_enter(426), io_uring_register(427), open_tree(428), move_mount(429), fsopen(430), fsconfig(431), fsmount(432), fspick(433), clone3(435), mount_setattr(442), quotactl_fd(443).
//
// clone(56), clone3(435) and socket(41) are intentionally omitted here and
// handled by dedicated BPF rules in installSeccomp: clone with any
// CLONE_NEW* flag returns EPERM, clone3 returns ENOSYS (glibc fallback),
// and socket(AF_PACKET) returns EPERM while other sockets are allowed.
package sandbox

var seccompAllowedSyscalls = []uint32{
	0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
	16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
	32, 33, 34, 35, 36, 37, 38, 39, 40, 42, 43, 44, 45, 46, 47, 48,
	49, 50, 51, 52, 53, 54, 55, 57, 58, 59, 60, 61, 62, 63, 64, 65,
	66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81,
	82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97,
	98, 99, 100, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114,
	115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130,
	131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146,
	147, 148, 149, 150, 151, 152, 153, 154, 156, 157, 158, 160, 162, 172, 173, 174,
	177, 178, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193,
	194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209,
	210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223, 224, 225,
	226, 228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239, 240, 241, 242,
	243, 244, 245, 247, 251, 252, 253, 254, 255, 256, 257, 258, 259, 260, 261, 262,
	263, 264, 265, 266, 267, 268, 269, 270, 271, 273, 274, 275, 276, 277, 278, 279,
	280, 281, 282, 283, 284, 285, 286, 287, 288, 289, 290, 291, 292, 293, 294, 295,
	296, 297, 299, 300, 301, 302, 306, 307, 309, 314, 315, 316, 318, 319, 322, 324,
	325, 326, 327, 328, 329, 330, 331, 332, 333, 334, 424, 434, 436, 437, 438, 439,
	440, 441, 444, 445, 446, 447, 448, 449, 450, 451, 452, 453, 454, 455, 456, 457,
	458, 459, 460, 461,
}
