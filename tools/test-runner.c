// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 *
 *  BlueZ - Bluetooth protocol stack for Linux
 *
 *  Copyright (C) 2012-2014  Intel Corporation. All rights reserved.
 *
 *
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#define _GNU_SOURCE
#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdbool.h>
#include <signal.h>
#include <string.h>
#include <stdarg.h>
#include <getopt.h>
#include <poll.h>
#include <dirent.h>
#include <limits.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/mount.h>
#include <sys/param.h>
#include <sys/reboot.h>

#if defined(__GNUC__) && (defined(__i386__) || defined(__amd64__))
#include <cpuid.h>
#define HAVE_GET_CPUID
#endif

#include "bluetooth/bluetooth.h"
#include "bluetooth/hci.h"
#include "bluetooth/hci_lib.h"
#include "tools/hciattach.h"

#include <elf.h>

#ifndef WAIT_ANY
#define WAIT_ANY (-1)
#endif

#define ARRAY_SIZE(arr) (sizeof(arr) / sizeof((arr)[0]))

#define _cleanup_(f) __attribute__((cleanup(f)))

#define CMDLINE_MAX (2048 * 10)
#define EXTRA_OPT_MAX 64
#define DAEMON_LOG_VPORT_NAME "bluetoothd.log"

static bool daemon_log;
static const char *daemon_log_path;

static const char *own_binary;
static char **test_argv;
static int test_argc;

static bool run_auto = false;
static bool start_dbus = false;
static bool start_dbus_session;
static bool start_daemon = false;
static bool start_monitor = false;
static bool qemu_host_cpu = false;
/* Simulated time with User Mode Linux: -1 if supported by the kernel */
static int time_travel = -1;
static int num_devs = 0;
static int num_emulator = 0;
static const char *device_path = "/tmp/bt-server-bredr";
static const char *qemu_binary = NULL;
static const char *kernel_image = NULL;
static char *audio_server;
static char *usb_dev;
static char *pcie_dev;
static char *extra_opts[EXTRA_OPT_MAX];
static int num_extra_opts;
static const char *virtiofsd = "/usr/libexec/virtiofsd";

struct strv {
	char **strv;
	size_t size;
	size_t i;
};

#define STRV_ERROR(s) ((s).size == 0)

static void __attribute__((format(printf, 2, 3)))
strv_append(struct strv *s, const char *fmt, ...)
{
	va_list ap;
	int ret;

	if (s->size == 0 || s->i >= s->size - 1)
		goto fail;

	va_start(ap, fmt);
	ret = vasprintf(&s->strv[s->i], fmt, ap);
	va_end(ap);

	if (ret < 0) {
		perror("vasprintf");
		s->strv[s->i] = NULL;
		goto fail;
	}

	s->strv[++s->i] = NULL;
	return;

fail:
	s->size = 0;
}

static void strv_concat(struct strv *s, const char *const *str)
{
	while (*str) {
		strv_append(s, "%s", *str);
		str++;
	}
}

static void strv_cleanup(struct strv *s)
{
	size_t i;

	for (i = 0; i < s->i; ++i)
		free(s->strv[i]);

	memset(s, 0, sizeof(*s));
}

static const char *qemu_table[] = {
#if defined(__aarch64__)
	"qemu-system-aarch64",
	"/usr/bin/qemu-system-aarch64",
#else
	"qemu-system-x86_64",
	"qemu-system-i386",
	"/usr/bin/qemu-system-x86_64",
	"/usr/bin/qemu-system-i386",
#endif
	NULL
};

static const char *find_qemu(void)
{
	int i;

	for (i = 0; qemu_table[i]; i++) {
		struct stat st;

		if (!stat(qemu_table[i], &st))
			return qemu_table[i];
	}

	return NULL;
}

static const char *kernel_table[] = {
#if defined(__aarch64__)
	"Image",
	"arch/arm64/boot/Image",
#else
	"bzImage",
	"arch/x86/boot/bzImage",
	"vmlinux",
	"arch/x86/boot/vmlinux",
	"linux",
#endif
	NULL
};

/* A User Mode Linux kernel is an executable with the .uml.setup.init
 * section, through which it registers its command line options.
 */
static bool is_uml_kernel(const char *path)
{
	Elf64_Ehdr ehdr;
	Elf64_Shdr *shdrs = NULL;
	char *names = NULL;
	bool found = false;
	size_t size;
	FILE *fp;
	int i;

	fp = fopen(path, "re");
	if (!fp)
		return false;

	if (fread(&ehdr, sizeof(ehdr), 1, fp) != 1 ||
			memcmp(ehdr.e_ident, ELFMAG, SELFMAG) ||
			ehdr.e_ident[EI_CLASS] != ELFCLASS64 ||
			ehdr.e_shentsize != sizeof(Elf64_Shdr) ||
			ehdr.e_shstrndx >= ehdr.e_shnum)
		goto done;

	shdrs = calloc(ehdr.e_shnum, sizeof(*shdrs));
	if (!shdrs || fseek(fp, ehdr.e_shoff, SEEK_SET) ||
			fread(shdrs, sizeof(*shdrs), ehdr.e_shnum, fp) !=
							ehdr.e_shnum)
		goto done;

	size = shdrs[ehdr.e_shstrndx].sh_size;
	names = calloc(1, size + 1);
	if (!names || fseek(fp, shdrs[ehdr.e_shstrndx].sh_offset, SEEK_SET) ||
			fread(names, size, 1, fp) != 1)
		goto done;

	for (i = 0; i < ehdr.e_shnum; i++) {
		if (shdrs[i].sh_name < size &&
				!strcmp(names + shdrs[i].sh_name,
						".uml.setup.init")) {
			found = true;
			break;
		}
	}

done:
	free(names);
	free(shdrs);
	fclose(fp);
	return found;
}

static bool is_uml_guest(void)
{
	char cmdline[CMDLINE_MAX];
	bool uml = false;
	FILE *fp;

	fp = fopen("/proc/cmdline", "re");
	if (!fp)
		return false;

	if (fgets(cmdline, sizeof(cmdline), fp))
		uml = strstr(cmdline, "TESTUML=1") != NULL;

	fclose(fp);
	return uml;
}

#define VIRTIO_UML_DRIVER "/sys/bus/platform/drivers/virtio-uml"

/* User Mode Linux unbinds its virtio devices when powering off, in atomic
 * context where their drivers cannot sleep, so unbind them before.
 */
static void uml_unbind_virtio(void)
{
	struct dirent *d;
	DIR *dir;
	int fd;

	dir = opendir(VIRTIO_UML_DRIVER);
	if (!dir)
		return;

	fd = open(VIRTIO_UML_DRIVER "/unbind", O_WRONLY | O_CLOEXEC);
	if (fd < 0) {
		closedir(dir);
		return;
	}

	while ((d = readdir(dir))) {
		if (strncmp(d->d_name, "virtio-uml.", 11))
			continue;

		if (write(fd, d->d_name, strlen(d->d_name)) < 0)
			perror("Failed to unbind virtio device");
	}

	close(fd);
	closedir(dir);
}

static bool find_kernel(const char *root, char path[PATH_MAX])
{
	struct stat st;
	int i;

	if (root) {
		snprintf(path, PATH_MAX, "%s", root);
		if (stat(path, &st))
			return false;
		if (!(st.st_mode & S_IFDIR))
			return true;
	}

	for (i = 0; kernel_table[i]; i++) {
		if (root)
			snprintf(path, PATH_MAX, "%s/%s", root,
						kernel_table[i]);
		else
			snprintf(path, PATH_MAX, "%s",
						kernel_table[i]);
		if (!stat(path, &st))
			return true;
	}

	return false;
}

static const struct {
	const char *target;
	const char *linkpath;
} dev_table[] = {
	{ "/proc/self/fd",	"/dev/fd"	},
	{ "/proc/self/fd/0",	"/dev/stdin"	},
	{ "/proc/self/fd/1",	"/dev/stdout"	},
	{ "/proc/self/fd/2",	"/dev/stderr"	},
	{ }
};

static const struct {
	const char *fstype;
	const char *target;
	const char *options;
	unsigned long flags;
} mount_table[] = {
	{ "sysfs",    "/sys",     NULL,        MS_NOSUID|MS_NOEXEC|MS_NODEV },
	{ "proc",     "/proc",    NULL,        MS_NOSUID|MS_NOEXEC|MS_NODEV },
	{ "devtmpfs", "/dev",     "mode=0755", MS_NOSUID|MS_STRICTATIME },
	{ "devpts",   "/dev/pts", "mode=0620", MS_NOSUID|MS_NOEXEC },
	{ "tmpfs",    "/dev/shm", "mode=1777", MS_NOSUID|MS_NODEV|MS_STRICTATIME },
	{ "tmpfs",    "/run",     "mode=0755", MS_NOSUID|MS_NODEV|MS_STRICTATIME },
	{ "tmpfs",    "/tmp",              NULL, 0 },
	{ "debugfs",  "/sys/kernel/debug", NULL, 0 },
	{ }
};

static const char *config_table[] = {
	"/var/lib/bluetooth",
	"/etc/bluetooth",
	"/etc/dbus-1",
	"/usr/share/dbus-1",
	NULL
};

static void enable_printk(void)
{
	FILE *f;

	f = fopen("/proc/sys/kernel/printk", "w");
	if (!f) {
		perror("Failed to set printk");
		return;
	}

	/* Restore printk loglevel, undoing 'quiet' in cmdline (suppress early
	 * on-boot messages), to show WARN_ON etc. Suppress level>=6(INFO), set
	 * default_msg:4(WARN) & min:1, default:7. See man 2 syslog.
	 */
	fprintf(f, "6 4 1 7");
	fclose(f);
}

static void prepare_sandbox(void)
{
	int i;

	for (i = 0; mount_table[i].fstype && mount_table[i].target; i++) {
		struct stat st;

		if (lstat(mount_table[i].target, &st) < 0) {
			printf("Creating %s\n", mount_table[i].target);
			mkdir(mount_table[i].target, 0755);
		}

		printf("Mounting %s to %s\n", mount_table[i].fstype,
						mount_table[i].target);

		/* The kernel may have mounted it already, e.g. devtmpfs
		 * with CONFIG_DEVTMPFS_MOUNT.
		 */
		if (mount(mount_table[i].fstype,
				mount_table[i].target,
				mount_table[i].fstype,
				mount_table[i].flags,
				mount_table[i].options) < 0 && errno != EBUSY)
			perror("Failed to mount filesystem");
	}

	for (i = 0; dev_table[i].target; i++) {
		printf("Linking %s to %s\n", dev_table[i].linkpath,
						dev_table[i].target);

		if (symlink(dev_table[i].target, dev_table[i].linkpath) < 0)
			perror("Failed to create device symlink");
	}

	printf("Creating new session group leader\n");
	setsid();

	printf("Setting controlling terminal\n");
	ioctl(STDIN_FILENO, TIOCSCTTY, 1);

	for (i = 0; config_table[i]; i++) {
		printf("Mounting tmpfs to %s\n", config_table[i]);

		if (mount("tmpfs", config_table[i], "tmpfs",
				MS_NOSUID|MS_NOEXEC|MS_NODEV|MS_STRICTATIME,
				"mode=0755") < 0)
			perror("Failed to mount filesystem");
	}

	enable_printk();
}

static const char *const qemu_argv[] = {
	"-nodefaults",
	"-no-user-config",
	"-monitor", "none",
	"-display", "none",
	"-m", "256M",
	"-net", "none",
	"-no-reboot",
	"-chardev", "stdio,id=con,mux=on",
	"-serial", "chardev:con",
	"-device", "virtio-serial",
	"-device", "virtconsole,chardev=con,name=console.0",
	NULL
};

static char *const qemu_envp[] = {
	"HOME=/",
	NULL
};

static void check_virtualization(void)
{
#ifdef HAVE_GET_CPUID
	unsigned int eax, ebx, ecx, edx;

	if (__get_cpuid(1, &eax, &ebx, &ecx, &edx) && (ecx & (1 << 5)))
		printf("Found support for Virtual Machine eXtensions\n");
#elif defined(__aarch64__)
	if (access("/dev/kvm", R_OK | W_OK) < 0)
		fprintf(stderr, "No access to /dev/kvm, falling back to TCG\n");
#endif
}

#define PCI_DEVICES_PATH "/sys/bus/pci/devices"

static char pcie_bdf[16];
static char pcie_driver[64];

static bool sysfs_write(const char *path, const char *value)
{
	int fd;
	ssize_t len;

	fd = open(path, O_WRONLY);
	if (fd < 0) {
		perror(path);
		return false;
	}

	len = write(fd, value, strlen(value));
	close(fd);

	if (len < 0) {
		perror(path);
		return false;
	}

	return true;
}

static bool pcie_parse_bdf(const char *opts, char *bdf, size_t size)
{
	unsigned int domain, bus, dev, func;
	const char *ptr;
	char addr[32];
	size_t len;

	ptr = strstr(opts, "host=");
	if (!ptr)
		return false;

	ptr += 5;
	len = strcspn(ptr, ",");
	if (!len || len >= sizeof(addr))
		return false;

	memcpy(addr, ptr, len);
	addr[len] = '\0';

	if (sscanf(addr, "%x:%x:%x.%x", &domain, &bus, &dev, &func) != 4) {
		domain = 0;
		if (sscanf(addr, "%x:%x.%x", &bus, &dev, &func) != 3) {
			fprintf(stderr, "Invalid PCI address %s\n", addr);
			return false;
		}
	}

	snprintf(bdf, size, "%04x:%02x:%02x.%x", domain, bus, dev, func);

	return true;
}

static void load_module(const char *name)
{
	pid_t pid;

	pid = fork();
	if (pid < 0)
		return;

	if (pid == 0) {
		char *argv[3] = { "/sbin/modprobe", (char *) name, NULL };

		execv(argv[0], argv);
		exit(EXIT_FAILURE);
	}

	waitpid(pid, NULL, 0);
}

/* Returns the name of the driver currently bound to the given device, or
 * NULL if the device is not bound to any driver.
 */
static const char *pcie_get_driver(const char *bdf, char *buf, size_t size)
{
	char path[PATH_MAX], link[PATH_MAX];
	const char *name;
	ssize_t len;

	snprintf(path, sizeof(path), PCI_DEVICES_PATH "/%s/driver", bdf);

	len = readlink(path, link, sizeof(link) - 1);
	if (len < 0)
		return NULL;

	link[len] = '\0';

	name = strrchr(link, '/');
	name = name ? name + 1 : link;

	snprintf(buf, size, "%.*s", (int) size - 1, name);

	return buf;
}

static bool pcie_probe(const char *bdf)
{
	return sysfs_write("/sys/bus/pci/drivers_probe", bdf);
}

/* VFIO can only pass through a device if every other device in its IOMMU
 * group is either unbound or already handled by VFIO, so check that before
 * taking the device away from its driver.
 */
static bool pcie_group_viable(const char *bdf)
{
	char path[PATH_MAX], driver[64];
	struct dirent *entry;
	bool viable = true;
	DIR *dir;

	snprintf(path, sizeof(path),
			PCI_DEVICES_PATH "/%s/iommu_group/devices", bdf);

	dir = opendir(path);
	if (!dir) {
		fprintf(stderr, "No IOMMU group for %s, "
				"is the IOMMU enabled?\n", bdf);
		return false;
	}

	while ((entry = readdir(dir))) {
		const char *name = entry->d_name;

		if (name[0] == '.' || !strcmp(name, bdf))
			continue;

		if (!pcie_get_driver(name, driver, sizeof(driver)) ||
				!strcmp(driver, "vfio-pci") ||
				!strcmp(driver, "pci-stub"))
			continue;

		fprintf(stderr, "Device %s in the same IOMMU group is bound "
				"to %s\n", name, driver);
		viable = false;
	}

	closedir(dir);

	if (!viable)
		fprintf(stderr, "IOMMU group of %s is not viable for "
				"passthrough\n", bdf);

	return viable;
}

/* Binds the device given with -P to vfio-pci so it can be handed to the
 * guest, remembering the driver it was bound to so it can be restored once
 * the guest is done with it.
 */
static void pcie_bind_vfio(void)
{
	char path[PATH_MAX];
	const char *driver;
	struct stat st;

	if (!pcie_parse_bdf(pcie_dev, pcie_bdf, sizeof(pcie_bdf)))
		return;

	snprintf(path, sizeof(path), PCI_DEVICES_PATH "/%s", pcie_bdf);
	if (stat(path, &st) < 0) {
		fprintf(stderr, "PCI device %s not found\n", pcie_bdf);
		exit(EXIT_FAILURE);
	}

	load_module("vfio-pci");

	driver = pcie_get_driver(pcie_bdf, pcie_driver, sizeof(pcie_driver));
	if (driver && !strcmp(driver, "vfio-pci")) {
		printf("Device %s already bound to vfio-pci\n", pcie_bdf);
		pcie_bdf[0] = '\0';
		return;
	}

	if (!pcie_group_viable(pcie_bdf))
		exit(EXIT_FAILURE);

	if (driver) {
		printf("Unbinding %s from %s\n", pcie_bdf, driver);

		snprintf(path, sizeof(path),
				PCI_DEVICES_PATH "/%s/driver/unbind", pcie_bdf);
		if (!sysfs_write(path, pcie_bdf)) {
			fprintf(stderr, "Failed to unbind %s\n", pcie_bdf);
			exit(EXIT_FAILURE);
		}
	} else {
		pcie_driver[0] = '\0';
	}

	printf("Binding %s to vfio-pci\n", pcie_bdf);

	snprintf(path, sizeof(path),
			PCI_DEVICES_PATH "/%s/driver_override", pcie_bdf);
	if (!sysfs_write(path, "vfio-pci") || !pcie_probe(pcie_bdf)) {
		fprintf(stderr, "Failed to bind %s to vfio-pci\n", pcie_bdf);
		exit(EXIT_FAILURE);
	}
}

/* Undoes pcie_bind_vfio() */
static void pcie_unbind_vfio(void)
{
	char path[PATH_MAX];

	if (!pcie_bdf[0])
		return;

	printf("Unbinding %s from vfio-pci\n", pcie_bdf);

	snprintf(path, sizeof(path),
			PCI_DEVICES_PATH "/%s/driver/unbind", pcie_bdf);
	sysfs_write(path, pcie_bdf);

	snprintf(path, sizeof(path),
			PCI_DEVICES_PATH "/%s/driver_override", pcie_bdf);
	sysfs_write(path, "\n");

	if (!pcie_driver[0])
		return;

	printf("Binding %s back to %s\n", pcie_bdf, pcie_driver);

	pcie_probe(pcie_bdf);
}

static bool check_virtiofsd(void)
{
	if (!virtiofsd)
		return false;

	if (access(virtiofsd, X_OK)) {
		fprintf(stderr, "%s not available: virtiofs disabled\n",
								virtiofsd);
		return false;
	}

	return true;
}

struct rootfs {
	char tmpdir[PATH_MAX - 16];
	pid_t pid;
};

static volatile sig_atomic_t terminate;

static void terminate_signal(int sig)
{
	terminate = 1;
}

#define COVERAGE_TAG "bluez-coverage"

static bool coverage_enabled(void)
{
#ifdef HAVE_COVERAGE
	return true;
#else
	return false;
#endif
}

/* The root filesystem is shared read-only, so gcov would be unable to write
 * the .gcda files of the binaries run inside the guest. Share the build
 * directory writable so it can be mounted over the read-only one.
 */
static void coverage_setup(struct strv *argv, const char *dir)
{
	if (!coverage_enabled())
		return;

	strv_append(argv, "-fsdev");
	strv_append(argv, "local,id=fsdev-coverage,path=%s,readonly=off,"
				"security_model=none,multidevs=remap", dir);
	strv_append(argv, "-device");
	strv_append(argv, "virtio-9p-pci,fsdev=fsdev-coverage,"
					"mount_tag=" COVERAGE_TAG);
}

static void coverage_mount(const char *dir)
{
	if (!coverage_enabled())
		return;

	printf("Mounting %s writable for coverage\n", dir);

	if (is_uml_guest()) {
		if (mount("none", dir, "hostfs", 0, dir) < 0)
			perror("Failed to mount coverage directory");
		return;
	}

	if (mount(COVERAGE_TAG, dir, "9p", 0,
				"trans=virtio,version=9p2000.L") < 0)
		perror("Failed to mount coverage directory");
}

static bool rootfs_setup(struct rootfs *r, struct strv *argv)
{
	const char *mem = "256M";
	size_t i;

	memset(r, 0, sizeof(*r));

	if (!virtiofsd) {
		strv_append(argv, "-fsdev");
		strv_append(argv, "local,id=fsdev-root,path=/,readonly=on,"
					"security_model=none,multidevs=remap");
		strv_append(argv, "-device");
		strv_append(argv, "virtio-9p-pci,fsdev=fsdev-root,"
							"mount_tag=/dev/root");
		return true;
	}

	/* Make sure to clean up the tmpdir always on SIGINT */
	signal(SIGINT, terminate_signal);
	signal(SIGTERM, terminate_signal);
	signal(SIGHUP, terminate_signal);

	snprintf(r->tmpdir, ARRAY_SIZE(r->tmpdir),
					"/tmp/bluez-test-runner.XXXXXX");
	if (!mkdtemp(r->tmpdir)) {
		perror("mkdtemp failed");
		return false;
	}

	strv_append(argv, "-chardev");
	strv_append(argv, "socket,id=virtiofs0,path=%s/virtiofs", r->tmpdir);
	strv_append(argv, "-device");
	strv_append(argv, "vhost-user-fs-pci,queue-size=1024,"
					"chardev=virtiofs0,tag=/dev/root");

	/* Find out memory size */
	for (i = 0; i + 1 < argv->i; ++i) {
		if (strcmp(argv->strv[i], "-m") == 0)
			mem = argv->strv[i+1];
	}
	for (i = 0; i + 1 < (size_t)num_extra_opts; ++i) {
		if (strcmp(extra_opts[i], "-m") == 0)
			mem = extra_opts[i+1];
	}
	if (!mem[0] || !strchr("kKmMgGtT", mem[strlen(mem) - 1])) {
		fprintf(stderr, "Can't parse -m %s for virtiofs\n", mem);
		return false;
	}

	strv_append(argv, "-object");
	strv_append(argv, "memory-backend-memfd,id=mem0,size=%s,share=on", mem);
	strv_append(argv, "-numa");
	strv_append(argv, "node,memdev=mem0");

	return true;
}

static bool rootfs_start(struct rootfs *r)
{
	pid_t pid;
	char path[PATH_MAX];
	struct stat st;

	if (!virtiofsd)
		return true;

	printf("Using virtiofsd %s\n", virtiofsd);

	snprintf(path, sizeof(path), "%s/virtiofs", r->tmpdir);

	pid = fork();
	if (pid < 0) {
		perror("fork");
		return false;
	}

	if (pid == 0) {
		char *envp[1];
		const char *cmd[] = {
			virtiofsd,
			"--socket-path", path,
			"--shared-dir", "/",
			"--readonly",
			"--tag", "/dev/root",
			/* Drop unnecessary capabilities, if run as root */
			"--modcaps=-chown:-dac_override:-fowner:-fsetid:"
					"-setgid:-setuid:-mknod:-setfcap",
			/*
			 * Disabling namespace sandbox is needed to allow the
			 * guest to mount other virtio/9p filesystems.
			 */
			"--sandbox", "none",
			NULL
		};

		envp[0] = NULL;
		execve(cmd[0], (char **)cmd, envp);
		exit(EXIT_FAILURE);
	}

	r->pid = pid;

	while (!terminate) {
		int status;
		pid_t ret;

		if (!stat(path, &st))
			break;

		ret = waitpid(pid, &status, WNOHANG);
		if (ret < 0 && errno == EINTR) {
			continue;
		} else if (ret < 0) {
			perror("waitpid");
			return false;
		} else if (ret) {
			fprintf(stderr, "%s failed to start\n", virtiofsd);
			r->pid = 0;
			return false;
		}

		sleep(1);
	}

	return !terminate;
}

static void rootfs_cleanup(struct rootfs *r)
{
	char path[PATH_MAX];
	int status;

	if (r->pid > 0) {
		kill(r->pid, SIGTERM);
		while (waitpid(r->pid, &status, 0) < 0) {
			if (errno != EINTR)
				break;
		}
	}

	if (r->tmpdir[0]) {
		snprintf(path, sizeof(path), "%s/virtiofs", r->tmpdir);
		unlink(path);
		snprintf(path, sizeof(path), "%s/virtiofs.pid", r->tmpdir);
		unlink(path);
		rmdir(r->tmpdir);
	}

	memset(r, 0, sizeof(*r));
}

static pid_t qemu_pid;

/* Forwards the signal to QEMU so it can shutdown, the host driver is then
 * restored once it is reaped.
 */
static void qemu_signal(int sig)
{
	if (qemu_pid > 0)
		kill(qemu_pid, sig);
}

static int start_qemu(void)
{
	char cwd[PATH_MAX/2], initcmd[PATH_MAX], testargs[PATH_MAX];
	const char *fscmdline;
	const char *earlycon;
	const char *noacpi;
	char cmdline[CMDLINE_MAX];
	char *argv_strv[EXTRA_OPT_MAX + 64];
	struct strv _cleanup_(strv_cleanup) argv = { argv_strv,
							ARRAY_SIZE(argv_strv) };
	struct rootfs _cleanup_(rootfs_cleanup) rootfs = {{0}};
	int i, pos, status = 0;
	pid_t pid;

	check_virtualization();

	if (!getcwd(cwd, sizeof(cwd)))
		strcat(cwd, "/");

	if (own_binary[0] == '/')
		snprintf(initcmd, sizeof(initcmd), "%s", own_binary);
	else
		snprintf(initcmd, sizeof(initcmd), "%s/%s", cwd, own_binary);

	pos = snprintf(testargs, sizeof(testargs), "%s", test_argv[0] ? : "");

	for (i = 1; i < test_argc; i++) {
		int len = sizeof(testargs) - pos;
		int n = snprintf(testargs + pos, len, " %s", test_argv[i]);

		if (n < 0 || n >= len) {
			fprintf(stderr, "Buffer overflow detected in "
					"testargs\n");
			return EXIT_FAILURE;
		}

		pos += n;
	}

	if (!virtiofsd)
		fscmdline = "rootfstype=9p root=/dev/root "
				"rootflags=trans=virtio,version=9p2000.u";
	else
		fscmdline = "rootfstype=virtiofs root=/dev/root";

#if defined(__aarch64__)
	earlycon = "earlycon";
	noacpi = "";
#else
	earlycon = "earlyprintk=serial";
	/* PCIe passthrough requires ACPI and APIC for device enumeration
	 * and MSI interrupts.
	 */
	noacpi = pcie_dev ? "" : "acpi=off pci=noacpi noapic";
#endif

	snprintf(cmdline, sizeof(cmdline),
				"console=hvc0 %s "
				"no_hash_pointers=1 %s %s quiet ro init=%s "
				"TESTHOME=%s TESTDBUS=%u TESTDAEMON=%u "
				"DAEMONLOG=%u "
				"TESTDBUSSESSION=%u XDG_RUNTIME_DIR=/run/user/0 "
				"TESTMONITOR=%u TESTEMULATOR=%u TESTDEVS=%d "
				"TESTAUTO=%u TESTAUDIO='%s' TESTARGS=\'%s\'",
				earlycon,
				fscmdline,
				noacpi,
				initcmd, cwd, start_dbus, start_daemon,
				daemon_log,
				start_dbus_session,
				start_monitor, num_emulator, num_devs,
				run_auto, audio_server ? audio_server : "",
				testargs);

	/* Make sure qemu_binary is not null */
	if (!qemu_binary) {
		fprintf(stderr, "No QEMU binary is set\n");
		return EXIT_FAILURE;
	}

	strv_append(&argv, "%s", qemu_binary);
	strv_concat(&argv, qemu_argv);

#if defined(__aarch64__)
	strv_append(&argv, "-machine");
	strv_append(&argv, "virt,gic-version=max,accel=kvm:tcg");

	strv_append(&argv, "-cpu");
	strv_append(&argv, qemu_host_cpu ? "host" : "max");
#else
	/* Interrupt remapping is required to pass through a device using
	 * MSI-X, which in turn needs the split irqchip.
	 */
	strv_append(&argv, "-machine");
	strv_append(&argv, "type=q35,accel=kvm:tcg%s",
			pcie_dev ? ",kernel-irqchip=split" : "");

	if (qemu_host_cpu) {
		strv_append(&argv, "-cpu");
		strv_append(&argv, "host");
	}
#endif

	strv_append(&argv, "-kernel");
	strv_append(&argv, "%s", kernel_image);
	strv_append(&argv, "-append");
	strv_append(&argv, "%s", cmdline);

	coverage_setup(&argv, cwd);

	for (i = 0; i < num_devs; i++) {
		strv_append(&argv, "-chardev");
		strv_append(&argv, "socket,path=%s,id=bt%d", device_path, i);
		strv_append(&argv, "-device");
		strv_append(&argv, "virtconsole,chardev=bt%d,name=bt.%d", i, i);
	}

	if (daemon_log) {
		strv_append(&argv, "-chardev");
		strv_append(&argv, "file,id=bluetoothd-log,path=%s",
			    daemon_log_path);
		strv_append(&argv, "-device");
		strv_append(&argv, "virtserialport,chardev=bluetoothd-log,"
						"name=" DAEMON_LOG_VPORT_NAME);
	}

	if (usb_dev) {
		strv_append(&argv, "-device");
		strv_append(&argv, "qemu-xhci");
		strv_append(&argv, "-device");
		strv_append(&argv, "%s", usb_dev);
	}

	if (pcie_dev) {
#if !defined(__aarch64__)
		strv_append(&argv, "-device");
		strv_append(&argv, "intel-iommu,intremap=on");
#endif
		strv_append(&argv, "-device");
		strv_append(&argv, "%s", pcie_dev);
	}

	if (!rootfs_setup(&rootfs, &argv))
		return EXIT_FAILURE;

	for (i = 0; i < num_extra_opts; ++i)
		strv_append(&argv, "%s", extra_opts[i]);

	if (STRV_ERROR(argv)) {
		fprintf(stderr, "Failed to build argument list\n");
		return EXIT_FAILURE;
	}

	if (!rootfs_start(&rootfs))
		return EXIT_FAILURE;

	/* Exec directly if no setup/cleanup needed */
	if (!pcie_dev && !rootfs.pid) {
		execve(argv.strv[0], argv.strv, qemu_envp);
		return EXIT_FAILURE;
	}

	if (pcie_dev)
		pcie_bind_vfio();

	pid = fork();
	if (pid < 0) {
		perror("Failed to fork new process");
		pcie_unbind_vfio();
		return EXIT_FAILURE;
	}

	if (pid == 0) {
		execve(argv.strv[0], argv.strv, qemu_envp);
		exit(EXIT_FAILURE);
	}

	qemu_pid = pid;

	/* Terminate QEMU rather than this process, so the host driver can be
	 * restored below.
	 */
	signal(SIGINT, qemu_signal);
	signal(SIGTERM, qemu_signal);
	signal(SIGHUP, qemu_signal);

	if (terminate)
		kill(qemu_pid, SIGTERM);

	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR)
			break;
	}

	qemu_pid = -1;

	if (pcie_dev)
		pcie_unbind_vfio();

	return WIFEXITED(status) ? WEXITSTATUS(status) : EXIT_FAILURE;
}

static const char *find_btvirt(void);

#define TT_DIR_MAX	32

/* A User Mode Linux kernel built with time travel support lists the
 * external mode, time-travel=ext, in its help.
 */
static bool uml_has_time_travel(void)
{
	char *line = NULL;
	bool found = false;
	size_t size = 0;
	int fds[2];
	FILE *fp;
	pid_t pid;

	if (pipe(fds) < 0)
		return false;

	pid = fork();
	if (pid < 0) {
		close(fds[0]);
		close(fds[1]);
		return false;
	}

	if (pid == 0) {
		dup2(fds[1], STDOUT_FILENO);
		close(fds[0]);
		close(fds[1]);
		execl(kernel_image, kernel_image, "--help", NULL);
		exit(EXIT_FAILURE);
	}

	close(fds[1]);

	fp = fdopen(fds[0], "r");
	if (!fp) {
		close(fds[0]);
		waitpid(pid, NULL, 0);
		return false;
	}

	while (getline(&line, &size, fp) > 0) {
		if (strstr(line, "time-travel=ext"))
			found = true;
	}

	free(line);
	fclose(fp);
	waitpid(pid, NULL, 0);

	return found;
}

/* Start btvirt as time travel calendar for the guest, in a new directory
 * for its socket. Returns the pid of btvirt, or -1 on failure.
 */
static pid_t start_calendar(char dir[TT_DIR_MAX])
{
	const char *btvirt;
	char opt[PATH_MAX], sock[PATH_MAX];
	struct stat st;
	pid_t pid;
	int i;

	btvirt = find_btvirt();
	if (!btvirt) {
		fprintf(stderr, "Failed to locate btvirt binary\n");
		return -1;
	}

	snprintf(dir, TT_DIR_MAX, "/tmp/test-runner-tt.XXXXXX");
	if (!mkdtemp(dir)) {
		perror("Failed to create time travel directory");
		return -1;
	}

	snprintf(opt, sizeof(opt), "--time=%s", dir);
	snprintf(sock, sizeof(sock), "%s/bt-time", dir);

	printf("Starting time travel calendar %s %s\n", btvirt, opt);

	pid = fork();
	if (pid < 0) {
		perror("Failed to fork new process");
		rmdir(dir);
		return -1;
	}

	if (pid == 0) {
		execl(btvirt, btvirt, opt, NULL);
		exit(EXIT_FAILURE);
	}

	for (i = 0; i < 100; i++) {
		if (!stat(sock, &st))
			return pid;

		if (waitpid(pid, NULL, WNOHANG) == pid)
			break;

		usleep(50000);
	}

	fprintf(stderr, "Time travel calendar did not start\n");
	kill(pid, SIGTERM);
	waitpid(pid, NULL, 0);
	rmdir(dir);

	return -1;
}

static void stop_calendar(pid_t pid, const char *dir)
{
	char sock[PATH_MAX];

	kill(pid, SIGTERM);
	waitpid(pid, NULL, 0);

	snprintf(sock, sizeof(sock), "%s/bt-time", dir);
	unlink(sock);
	rmdir(dir);
}

/* Run a User Mode Linux kernel with the host filesystem as root and this
 * binary as init, as start_qemu() does for QEMU. Extra options (-o) are
 * kernel parameters, e.g. time-travel=ext:<socket> or
 * virtio_uml.device=<socket>:<id> for devices served from the host.
 */
static int start_uml(void)
{
	char cwd[PATH_MAX/2], initcmd[PATH_MAX], testargs[PATH_MAX];
	char dir[TT_DIR_MAX];
	pid_t calendar = -1, pid;
	int status = EXIT_FAILURE << 8;
	char *argv_strv[EXTRA_OPT_MAX + 64];
	struct strv _cleanup_(strv_cleanup) argv = { argv_strv,
							ARRAY_SIZE(argv_strv) };
	int i, pos;

	if (!getcwd(cwd, sizeof(cwd)))
		strcat(cwd, "/");

	if (own_binary[0] == '/')
		snprintf(initcmd, sizeof(initcmd), "%s", own_binary);
	else
		snprintf(initcmd, sizeof(initcmd), "%s/%s", cwd, own_binary);

	pos = snprintf(testargs, sizeof(testargs), "%s", test_argv[0] ? : "");

	for (i = 1; i < test_argc; i++) {
		int len = sizeof(testargs) - pos;
		int n = snprintf(testargs + pos, len, " %s", test_argv[i]);

		if (n < 0 || n >= len) {
			fprintf(stderr, "Buffer overflow detected in "
					"testargs\n");
			return EXIT_FAILURE;
		}

		pos += n;
	}

	strv_append(&argv, "%s", kernel_image);
	strv_append(&argv, "mem=512M");
	/* UML keeps its PID file in uml_dir, ~/.uml by default */
	strv_append(&argv, "uml_dir=/tmp");
	/* No block device, UML would otherwise try to open root_fs */
	strv_append(&argv, "ubd0r=/dev/null");
	strv_append(&argv, "root=/dev/root");
	strv_append(&argv, "rootfstype=hostfs");
	strv_append(&argv, "hostfs=/");
	strv_append(&argv, "ro");
	strv_append(&argv, "quiet");
	/* Run the guest's processes with seccomp instead of ptrace */
	strv_append(&argv, "seccomp=on");
	strv_append(&argv, "con=null");
	strv_append(&argv, "con0=fd:0,fd:1");
	strv_append(&argv, "TESTUML=1");
	strv_append(&argv, "init=%s", initcmd);
	strv_append(&argv, "TESTHOME=%s", cwd);
	strv_append(&argv, "TESTDBUS=%u", start_dbus);
	strv_append(&argv, "TESTDAEMON=%u", start_daemon);
	strv_append(&argv, "TESTDBUSSESSION=%u", start_dbus_session);
	strv_append(&argv, "XDG_RUNTIME_DIR=/run/user/0");
	strv_append(&argv, "TESTMONITOR=%u", start_monitor);
	strv_append(&argv, "TESTEMULATOR=%u", num_emulator);
	strv_append(&argv, "TESTDEVS=0");
	strv_append(&argv, "TESTAUTO=%u", run_auto);
	strv_append(&argv, "TESTAUDIO='%s'", audio_server ? audio_server : "");
	strv_append(&argv, "TESTARGS='%s'", testargs);

	for (i = 0; i < num_extra_opts; ++i) {
		strv_append(&argv, "%s", extra_opts[i]);

		/* Time travel mode given with -o, e.g. an external calendar */
		if (!strncmp(extra_opts[i], "time-travel", 11))
			time_travel = 0;
	}

	if (time_travel) {
		calendar = start_calendar(dir);
		if (calendar < 0)
			return EXIT_FAILURE;

		strv_append(&argv, "time-travel=ext:%s/bt-time", dir);
	}

	if (STRV_ERROR(argv)) {
		fprintf(stderr, "Failed to build argument list\n");
		goto done;
	}

	/* Exec directly if there is no calendar to stop afterwards */
	if (!time_travel) {
		execve(argv.strv[0], argv.strv, qemu_envp);
		perror("Failed to start User Mode Linux");
		return EXIT_FAILURE;
	}

	pid = fork();
	if (pid < 0) {
		perror("Failed to fork new process");
		goto done;
	}

	if (pid == 0) {
		execve(argv.strv[0], argv.strv, qemu_envp);
		perror("Failed to start User Mode Linux");
		exit(EXIT_FAILURE);
	}

	qemu_pid = pid;

	signal(SIGINT, qemu_signal);
	signal(SIGTERM, qemu_signal);
	signal(SIGHUP, qemu_signal);

	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR)
			break;
	}

	qemu_pid = -1;

done:
	if (calendar > 0)
		stop_calendar(calendar, dir);

	return WIFEXITED(status) ? WEXITSTATUS(status) : EXIT_FAILURE;
}

static int open_serial(const char *path)
{
	struct termios ti;
	int fd, saved_ldisc, ldisc = N_HCI;

	fd = open(path, O_RDWR | O_NOCTTY);
	if (fd < 0) {
		perror("Failed to open serial port");
		return -1;
	}

	if (tcflush(fd, TCIOFLUSH) < 0) {
		perror("Failed to flush serial port");
		close(fd);
		return -1;
	}

	if (ioctl(fd, TIOCGETD, &saved_ldisc) < 0) {
		perror("Failed get serial line discipline");
		close(fd);
		return -1;
	}

	/* Switch TTY to raw mode */
	memset(&ti, 0, sizeof(ti));
	cfmakeraw(&ti);

	ti.c_cflag |= (B115200 | CLOCAL | CREAD);

	/* Set flow control */
	ti.c_cflag |= CRTSCTS;

	if (tcsetattr(fd, TCSANOW, &ti) < 0) {
		perror("Failed to set serial port settings");
		close(fd);
		return -1;
	}

	if (ioctl(fd, TIOCSETD, &ldisc) < 0) {
		perror("Failed set serial line discipline");
		close(fd);
		return -1;
	}

	printf("Switched line discipline from %d to %d\n", saved_ldisc, ldisc);

	return fd;
}

static int attach_proto(const char *path, unsigned int proto,
					unsigned int mandatory_flags,
					unsigned int optional_flags)
{
	unsigned int flags = mandatory_flags | optional_flags;
	int fd, dev_id;

	fd = open_serial(path);
	if (fd < 0)
		return -1;

	if (ioctl(fd, HCIUARTSETFLAGS, flags) < 0) {
		if (errno == EINVAL) {
			if (ioctl(fd, HCIUARTSETFLAGS, mandatory_flags) < 0) {
				perror("Failed to set mandatory flags");
				close(fd);
				return -1;
			}
		} else {
			perror("Failed to set flags");
			close(fd);
			return -1;
		}
	}

	if (ioctl(fd, HCIUARTSETPROTO, proto) < 0) {
		perror("Failed to set protocol");
		close(fd);
		return -1;
	}

	dev_id = ioctl(fd, HCIUARTGETDEVICE);
	if (dev_id < 0) {
		perror("Failed to get device id");
		close(fd);
		return -1;
	}

	printf("Device index %d attached\n", dev_id);

	return fd;
}

static void create_dbus_system_conf(void)
{
	FILE *fp;

	fp = fopen("/etc/dbus-1/system.conf", "we");
	if (!fp)
		return;

	fputs("<!DOCTYPE busconfig PUBLIC "
		"\"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\" "
		"\"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\n", fp);
	fputs("<busconfig>\n", fp);
	fputs("<type>system</type>\n", fp);
	fputs("<listen>unix:path=/run/dbus/system_bus_socket</listen>\n", fp);
	fputs("<policy context=\"default\">\n", fp);
	fputs("<allow user=\"*\"/>\n", fp);
	fputs("<allow own=\"*\"/>\n", fp);
	fputs("<allow send_type=\"method_call\"/>\n",fp);
	fputs("<allow send_type=\"signal\"/>\n", fp);
	fputs("<allow send_type=\"method_return\"/>\n", fp);
	fputs("<allow send_type=\"error\"/>\n", fp);
	fputs("<allow receive_type=\"method_call\"/>\n",fp);
	fputs("<allow receive_type=\"signal\"/>\n", fp);
	fputs("<allow receive_type=\"method_return\"/>\n", fp);
	fputs("<allow receive_type=\"error\"/>\n", fp);
	fputs("</policy>\n", fp);
	fputs("</busconfig>\n", fp);

	fclose(fp);

	if (symlink("/etc/dbus-1/system.conf",
				"/usr/share/dbus-1/system.conf") < 0)
		perror("Failed to create system.conf symlink");

	mkdir("/run/dbus", 0755);
}

static void create_dbus_session_conf(void)
{
	FILE *fp;

	fp = fopen("/etc/dbus-1/session.conf", "we");
	if (!fp)
		return;

	fputs("<!DOCTYPE busconfig PUBLIC "
		"\"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\" "
		"\"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\n", fp);
	fputs("<busconfig>\n", fp);
	fputs("<type>session</type>\n", fp);
	fputs("<listen>unix:path=/run/user/0/bus</listen>\n", fp);
	fputs("<policy context=\"default\">\n", fp);
	fputs("<allow user=\"*\"/>\n", fp);
	fputs("<allow own=\"*\"/>\n", fp);
	fputs("<allow send_type=\"method_call\"/>\n", fp);
	fputs("<allow send_type=\"signal\"/>\n", fp);
	fputs("<allow send_type=\"method_return\"/>\n", fp);
	fputs("<allow send_type=\"error\"/>\n", fp);
	fputs("<allow receive_type=\"method_call\"/>\n", fp);
	fputs("<allow receive_type=\"signal\"/>\n", fp);
	fputs("<allow receive_type=\"method_return\"/>\n", fp);
	fputs("<allow receive_type=\"error\"/>\n", fp);
	fputs("</policy>\n", fp);
	fputs("</busconfig>\n", fp);

	fclose(fp);

	if (symlink("/etc/dbus-1/session.conf",
				"/usr/share/dbus-1/session.conf") < 0)
		perror("Failed to create session.conf symlink");

	if (mkdir("/run/user", 0755) < 0) {
		fprintf(stderr, "unable to create /run/user directory\n");
		return;
	}
	if (mkdir("/run/user/0", 0755) < 0) {
		fprintf(stderr, "unable to create /run/user/0 directory\n");
		return;
	}
}

static pid_t start_dbus_daemon(bool session)
{
	char *argv[3], *envp[1];
	pid_t pid;
	int i;
	char *bus_type = session ? "session" : "system";
	char *socket_path = session ?
			"/run/user/0/bus" : "/run/dbus/system_bus_socket";

	argv[0] = "/usr/bin/dbus-daemon";
	if (session)
		argv[1] = "--session";
	else
		argv[1] = "--system";
	argv[2] = NULL;

	envp[0] = NULL;

	printf("Starting D-Bus %s daemon\n", bus_type);

	pid = fork();
	if (pid < 0) {
		perror("Failed to fork new process");
		return -1;
	}

	if (pid == 0) {
		execve(argv[0], argv, envp);
		exit(EXIT_SUCCESS);
	}

	printf("D-Bus %s daemon process %d created\n", bus_type, pid);

	for (i = 0; i < 20; i++) {
		struct stat st;

		if (!stat(socket_path, &st)) {
			printf("Found D-Bus %s daemon socket\n", bus_type);
			return pid;
		}

		sleep(1);
	}

	return -1;
}

static const char *daemon_table[] = {
	"bluetoothd",
	"src/bluetoothd",
	"/usr/sbin/bluetoothd",
	"/usr/libexec/bluetooth/bluetoothd",
	NULL
};

/* Find the virtio port by name */
static int open_vport_by_name(const char *port_name)
{
	/* Allow 32 bytes for the path and 256 for d_name. */
	char name_path[32 + 256];
	ssize_t name_len, len;
	struct dirent *entry;
	int name_fd;
	DIR *dir;

	dir = opendir("/sys/class/virtio-ports");
	if (!dir)
		return -1;

	name_len = strlen(port_name);

	while ((entry = readdir(dir))) {
		if (strncmp(entry->d_name, "vport", 5))
			continue;

		snprintf(name_path, sizeof(name_path),
			 "/sys/class/virtio-ports/%s/name", entry->d_name);

		name_fd = open(name_path, O_RDONLY);
		if (name_fd < 0)
			continue;

		len = read(name_fd, name_path, sizeof(name_path));
		close(name_fd);

		if (len < name_len)
			continue;

		if (strncmp(name_path, port_name, name_len))
			continue;

		snprintf(name_path, sizeof(name_path), "/dev/%s",
			 entry->d_name);

		closedir(dir);
		return open(name_path, O_WRONLY);
	}

	closedir(dir);
	errno = ENOENT;

	return -1;
}

static pid_t start_bluetooth_daemon(const char *home)
{
	const char *daemon = NULL;
	char *argv[6], *envp[2];
	pid_t pid;
	struct stat st;
	int i;

	if (chdir(home + 5) < 0) {
		perror("Failed to change home directory for daemon");
		return -1;
	}

	for (i = 0; daemon_table[i]; i++) {

		if (!stat(daemon_table[i], &st)) {
			daemon = daemon_table[i];
			break;
		}
	}

	if (!daemon) {
		fprintf(stderr, "Failed to locate Bluetooth daemon binary\n");
		return -1;
	}

	printf("Using Bluetooth daemon %s\n", daemon);

	argv[0] = (char *) daemon;
	argv[1] = "--nodetach";
	argv[2] = "-d";
	argv[3] = NULL;

	if (!stat("src/main.conf", &st)) {
		argv[3] = "-f";
		argv[4] = "src/main.conf";
		argv[5] = NULL;
	}

	envp[0] = "DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/dbus/system_bus_socket";
	envp[1] = NULL;

	printf("Starting Bluetooth daemon\n");

	pid = fork();
	if (pid < 0) {
		perror("Failed to fork new process");
		return -1;
	}

	if (pid == 0) {
		if (daemon_log) {
			int log_fd;

			log_fd = open_vport_by_name(DAEMON_LOG_VPORT_NAME);
			if (log_fd < 0) {
				perror("Failed to open daemon log vport");
				_exit(EXIT_FAILURE);
			}

			if (dup2(log_fd, STDOUT_FILENO) < 0 ||
			    dup2(log_fd, STDERR_FILENO) < 0) {
				perror("Failed to redirect daemon log");
				_exit(EXIT_FAILURE);
			}

			if (log_fd != STDOUT_FILENO &&
			    log_fd != STDERR_FILENO)
				close(log_fd);
		}

		execve(argv[0], argv, envp);
		exit(EXIT_SUCCESS);
	}

	printf("Bluetooth daemon process %d created\n", pid);

	return pid;
}

static const char *test_table[] = {
	"mgmt-tester",
	"smp-tester",
	"l2cap-tester",
	"rfcomm-tester",
	"sco-tester",
	"iso-tester",
	"mesh-tester",
	"ioctl-tester",
	"bnep-tester",
	"check-selftest",
	"tools/mgmt-tester",
	"tools/smp-tester",
	"tools/l2cap-tester",
	"tools/rfcomm-tester",
	"tools/sco-tester",
	"tools/iso-tester",
	"tools/mesh-tester",
	"tools/ioctl-tester",
	"tools/bnep-tester",
	"tools/check-selftest",
	NULL
};

static const char *monitor_table[] = {
	"btmon",
	"monitor/btmon",
	"/usr/bin/btmon",
	"/usr/sbin/btmon",
	NULL
};

static pid_t start_btmon(const char *home)
{
	const char *monitor = NULL;
	char *argv[3];
	pid_t pid;
	int i;

	if (chdir(home + 5) < 0) {
		perror("Failed to change home directory for monitor");
		return -1;
	}

	for (i = 0; monitor_table[i]; i++) {
		struct stat st;

		if (!stat(monitor_table[i], &st)) {
			monitor = monitor_table[i];
			break;
		}
	}

	if (!monitor) {
		fprintf(stderr, "Failed to locate Monitor binary\n");
		return -1;
	}

	printf("Using Monitor %s\n", monitor);

	argv[0] = (char *) monitor;
	argv[1] = "-t";
	argv[2] = NULL;

	printf("Starting Monitor\n");

	pid = fork();
	if (pid < 0) {
		perror("Failed to fork new process");
		return -1;
	}

	if (pid == 0) {
		execv(argv[0], argv);
		exit(EXIT_SUCCESS);
	}

	printf("Monitor process %d created\n", pid);

	return pid;
}

static const char *btvirt_table[] = {
	"btvirt",
	"emulator/btvirt",
	"/usr/bin/btvirt",
	"/usr/sbin/btvirt",
	NULL
};

static const char *find_btvirt(void)
{
	int i;

	for (i = 0; btvirt_table[i]; i++) {
		struct stat st;

		if (!stat(btvirt_table[i], &st))
			return btvirt_table[i];
	}

	return NULL;
}

static pid_t start_btvirt(const char *home, int num)
{
	const char *btvirt = NULL;
	char *argv[3];
	char strnum[16];
	pid_t pid;
	int i;

	if (chdir(home + 5) < 0) {
		perror("Failed to change home directory for daemon");
		return -1;
	}

	for (i = 0; btvirt_table[i]; i++) {
		struct stat st;

		if (!stat(btvirt_table[i], &st)) {
			btvirt = btvirt_table[i];
			break;
		}
	}

	if (!btvirt) {
		fprintf(stderr, "Failed to locate btvirt binary\n");
		return -1;
	}

	snprintf(strnum, sizeof(strnum), "-l%d", num);

	printf("Using %s\n", btvirt);

	argv[0] = (char *) btvirt;
	argv[1] = strnum;
	argv[2] = NULL;

	printf("Starting Emulator\n");

	pid = fork();
	if (pid < 0) {
		perror("Failed to fork new process");
		return -1;
	}

	if (pid == 0) {
		execv(argv[0], argv);
		exit(EXIT_SUCCESS);
	}

	printf("Emulator process %d created\n", pid);

	return pid;
}

static int create_pipewire_conf(void)
{
	static const char *const dirs[] = {
		"/run/conf",
		"/run/conf/wireplumber",
		"/run/conf/wireplumber/bluetooth.lua.d",
		"/run/conf/wireplumber/main.lua.d",
		NULL
	};
	int i;
	FILE *f;

	for (i = 0; dirs[i]; ++i)
		mkdir(dirs[i], 0755);

	/* Enable only Bluetooth part, disable whatever requires user DBus */
	f = fopen("/run/conf/wireplumber/main.lua.d/51-custom.lua", "w");
	if (!f)
		goto fail;

	fprintf(f, "alsa_monitor.enabled = false\n"
		"v4l2_monitor.enabled = false\n"
		"libcamera_monitor.enabled = false\n"
		"default_access.properties[\"enable-flatpak-portal\"]"
		" = false\n");
	fclose(f);

	f = fopen("/run/conf/wireplumber/bluetooth.lua.d/51-custom.lua", "w");
	if (!f)
		goto fail;

	fprintf(f, "bluez_monitor.properties[\"with-logind\"] = false\n"
		"bluez_midi_monitor.enabled = false\n");
	fclose(f);

	return 0;

fail:
	perror("Failed to create Pipewire config");
	return -1;
}

static int start_audio_server(pid_t pids[2])
{
	char *daemons[2] = {NULL, NULL};
	char wp_exe[PATH_MAX];
	char *ptr;
	char *envp[5];
	int i;

	for (i = 0; i < 2; ++i)
		pids[i] = -1;

	daemons[0] = audio_server;

	ptr = strrchr(audio_server, '/');
	if (ptr && !strcmp(ptr, "/pipewire")) {
		if (create_pipewire_conf())
			return -1;

		snprintf(wp_exe, sizeof(wp_exe), "%.*s/wireplumber",
				(int)(ptr - audio_server), audio_server);
		daemons[1] = wp_exe;

		setenv("PIPEWIRE_RUNTIME_DIR", "/run", 1);
	}

	envp[0] = "DBUS_SYSTEM_BUS_ADDRESS=unix:"
		"path=/run/dbus/system_bus_socket";
	envp[1] = "XDG_CONFIG_HOME=/run/conf";
	envp[2] = "XDG_STATE_HOME=/run";
	envp[3] = "XDG_RUNTIME_DIR=/run";
	envp[4] = NULL;

	for (i = 0; i < 2; ++i) {
		const char *daemon = daemons[i];
		char *argv[2];
		pid_t pid;

		if (!daemon)
			continue;

		printf("Starting audio server %s\n", daemon);

		argv[0] = (char *) daemon;
		argv[1] = NULL;

		pid = fork();
		if (pid < 0) {
			perror("Failed to fork new process");
			return -1;
		}

		if (pid == 0) {
			execve(argv[0], argv, envp);
			exit(EXIT_SUCCESS);
		}

		pids[i] = pid;

		printf("Audio server process %d created\n", pid);
	}

	return 0;
}

static void run_command(char *cmdname, char *home)
{
	char *argv[9], *envp[3];
	int pos = 0, idx = 0;
	int serial_fd;
	pid_t pid, dbus_pid, daemon_pid, monitor_pid, emulator_pid,
	      dbus_session_pid, audio_pid[2];
	int i;

	if (!home) {
		perror("Invalid parameter: TESTHOME");
		return;
	}

	/* home is "HOME=<dir>" */
	coverage_mount(home + 5);

	if (num_devs) {
		const char *node = "/dev/hvc1";
		unsigned int basic_flags, extra_flags;

		printf("Attaching BR/EDR controller to %s\n", node);

		basic_flags = (1 << HCI_UART_RESET_ON_INIT);
		extra_flags = (1 << HCI_UART_VND_DETECT);

		serial_fd = attach_proto(node, HCI_UART_H4, basic_flags,
								extra_flags);
	} else
		serial_fd = -1;

	if (start_dbus) {
		create_dbus_system_conf();
		dbus_pid = start_dbus_daemon(false);
	} else
		dbus_pid = -1;

	if (start_dbus_session) {
		create_dbus_session_conf();
		dbus_session_pid = start_dbus_daemon(true);
	} else
		dbus_session_pid = -1;

	if (start_daemon)
		daemon_pid = start_bluetooth_daemon(home);
	else
		daemon_pid = -1;

	if (start_monitor)
		monitor_pid = start_btmon(home);
	else
		monitor_pid = -1;

	if (num_emulator)
		emulator_pid = start_btvirt(home, num_emulator);
	else
		emulator_pid = -1;

	if (audio_server)
		start_audio_server(audio_pid);
	else
		audio_pid[0] = audio_pid[1] = -1;

start_next:
	if (!run_auto && !cmdname) {
		fprintf(stderr, "Missing command argument\n");
		return;
	}

	if (run_auto) {
		if (chdir(home + 5) < 0) {
			perror("Failed to change home test directory");
			return;
		}

		while (1) {
			struct stat st;

			if (!test_table[idx])
				return;

			if (!stat(test_table[idx], &st))
				break;

			idx++;
		}

		argv[0] = (char *) test_table[idx];
		argv[1] = "-q";
		argv[2] = NULL;
		cmdname = NULL;
	}

	pos = 0;
	envp[pos++] = "TERM=linux";
	if (home)
		envp[pos++] = home;
	envp[pos] = NULL;

	printf("Running command %s\n", cmdname ? cmdname : argv[0]);

	pid = fork();
	if (pid < 0) {
		perror("Failed to fork new process");
		if (serial_fd >= 0)
			close(serial_fd);
		return;
	}

	if (pid == 0) {
		if (home) {
			printf("Changing into directory %s\n", home + 5);
			if (chdir(home + 5) < 0)
				perror("Failed to change directory");
		}

		if (!cmdname)
			execve(argv[0], argv, envp);
		else
			execl("/bin/sh", "sh", "-c", cmdname, NULL);

		exit(EXIT_SUCCESS);
	}

	printf("New process %d created\n", pid);

	while (1)  {
		pid_t corpse;
		int status;

		corpse = waitpid(WAIT_ANY, &status, 0);
		if (corpse < 0 || corpse == 0)
			continue;

		if (WIFEXITED(status))
			printf("Process %d exited with status %d\n",
						corpse, WEXITSTATUS(status));
		else if (WIFSIGNALED(status))
			printf("Process %d terminated with signal %d\n",
						corpse, WTERMSIG(status));
		else if (WIFSTOPPED(status))
			printf("Process %d stopped with signal %d\n",
						corpse, WSTOPSIG(status));
		else if (WIFCONTINUED(status))
			printf("Process %d continued\n", corpse);

		if (corpse == dbus_pid) {
			printf("D-Bus system daemon terminated\n");
			dbus_pid = -1;
		}

		if (corpse == dbus_session_pid) {
			printf("D-Bus session daemon terminated\n");
			dbus_session_pid = -1;
		}

		if (corpse == daemon_pid) {
			printf("Bluetooth daemon terminated\n");
			daemon_pid = -1;
		}

		if (corpse == emulator_pid) {
			printf("Bluetooth emulator terminated\n");
			emulator_pid = -1;
		}

		if (corpse == monitor_pid) {
			printf("Bluetooth monitor terminated\n");
			monitor_pid = -1;
		}

		for (i = 0; i < 2; ++i) {
			if (corpse == audio_pid[i]) {
				printf("Audio server %d terminated\n", i);
				audio_pid[i] = -1;
			}
		}

		if (corpse == pid)
			break;
	}

	if (run_auto) {
		idx++;
		goto start_next;
	}

	for (i = 0; i < 2; ++i) {
		if (audio_pid[i] > 0)
			kill(audio_pid[i], SIGTERM);
	}

	if (daemon_pid > 0)
		kill(daemon_pid, SIGTERM);

	if (dbus_pid > 0)
		kill(dbus_pid, SIGTERM);

	if (dbus_session_pid > 0)
		kill(dbus_session_pid, SIGTERM);

	if (emulator_pid > 0)
		kill(emulator_pid, SIGTERM);

	if (monitor_pid > 0)
		kill(monitor_pid, SIGTERM);

	if (serial_fd >= 0)
		close(serial_fd);
}

static void run_tests(void)
{
	char cmdline[CMDLINE_MAX], *ptr, *cmds, *home = NULL;
	char *testargs_key;
	FILE *fp;

	fp = fopen("/proc/cmdline", "re");
	if (!fp) {
		fprintf(stderr, "Failed to open kernel command line\n");
		return;
	}

	ptr = fgets(cmdline, sizeof(cmdline), fp);
	fclose(fp);

	if (!ptr) {
		fprintf(stderr, "Failed to read kernel command line\n");
		return;
	}

	ptr = strstr(cmdline, "TESTARGS=");
	if (!ptr) {
		fprintf(stderr, "No test command section found\n");
		return;
	}

	testargs_key = ptr;
	cmds = ptr + 10;
	ptr = strchr(cmds, '\'');
	if (!ptr) {
		fprintf(stderr, "Malformed test command section\n");
		return;
	}

	*ptr = '\0';

	ptr = strstr(cmdline, "TESTAUTO=1");
	if (ptr) {
		printf("Automatic test execution requested\n");
		run_auto= true;
	}

	ptr = strstr(cmdline, "TESTDEVS=1");
	if (ptr) {
		printf("Attachment of devices requested\n");
		num_devs = 1;
	}

	ptr = strstr(cmdline, "TESTDBUS=1");
	if (ptr) {
		printf("D-Bus system daemon requested\n");
		start_dbus = true;
	}

	ptr = strstr(cmdline, "TESTDBUSSESSION=1");
	if (ptr) {
		printf("D-Bus session daemon requested\n");
		start_dbus_session = true;
	}

	ptr = strstr(cmdline, "TESTDAEMON=1");
	if (ptr) {
		printf("bluetoothd requested\n");
		start_daemon = true;
	}

	/* Ignore potential DAEMONLOG=1 in the test command */
	ptr = strstr(cmdline, "DAEMONLOG=1");
	if (ptr && ptr < testargs_key)
		daemon_log = true;

	ptr = strstr(cmdline, "TESTMONITOR=1");
	if (ptr) {
		printf("Monitor requested\n");
		start_monitor = true;
	}

	ptr = strstr(cmdline, "TESTEMULATOR=");
	if (ptr) {
		const char *strnum = ptr + 13;
		char *endptr = NULL;

		num_emulator = strtol(strnum, &endptr, 0);
		if (num_emulator > 0)
			printf("Emulator %u requested\n", num_emulator);
	}

	ptr = strstr(cmdline, "TESTAUDIO='");
	if (ptr) {
		const char *start = ptr + 11;
		const char *end = strchr(start, '\'');

		if (end && end != start) {
			audio_server = strndup(start, end - start);
			printf("Audio server %s requested\n", audio_server);
		}
	}

	ptr = strstr(cmdline, "TESTHOME=");
	if (ptr) {
		home = ptr + 4;
		ptr = strpbrk(ptr + 9, " \r\n");
		if (ptr)
			*ptr = '\0';
	}

	run_command(cmds, home);
}

static void usage(void)
{
	printf("test-runner - Automated test execution utility\n"
		"Usage:\n");
	printf("\ttest-runner [options] [--] <command> [args]\n");
	printf("Options:\n"
		"\t-a, --all,--auto       Find tests and run them\n"
		"\t-b, --dbus             Start D-Bus system daemon\n"
		"\t-s, --dbus-session     Start D-Bus session daemon\n"
		"\t-d, --daemon[=log_path] Start bluetoothd and log to a host file\n"
		"\t-m, --monitor          Start btmon\n"
		"\t-l, --emulator[=num]   Start btvirt\n"
		"\t-A, --audio[=path]     Start audio server\n"
		"\t-u, --unix[=path]      Provide serial device\n"
		"\t-U, --usb <qemu_args>  Provide USB device\n"
		"\t-P, --pcie <qemu_args> Provide PCIe device\n"
		"\t-q, --qemu <path>      QEMU binary\n"
		"\t-H, --qemu-host-cpu    Use host CPU (requires KVM support)\n"
		"\t-k, --kernel <image>   Kernel image or source tree path,\n"
		"\t                       x86: bzImage or User Mode Linux\n"
		"\t                       arm64: Image, Image.gz, vmlinuz.efi, uImage\n"
		"\t-F, --virtiofs[=<path>]  Virtiofsd path or 'no'\n"
		"\t-T, --time-travel      Run User Mode Linux on simulated\n"
		"\t                       time, with btvirt as calendar\n"
		"\t                       (default if supported)\n"
		"\t-R, --real-time        Run User Mode Linux on real time\n"
		"\t-o, --option <opt>     Additional argument passed to QEMU,\n"
		"\t                       or kernel parameter with User\n"
		"\t                       Mode Linux\n"
		"\t-h, --help             Show help options\n");
}

static const struct option main_options[] = {
	{ "all",     no_argument,       NULL, 'a' },
	{ "auto",    no_argument,       NULL, 'a' },
	{ "dbus",    no_argument,       NULL, 'b' },
	{ "dbus-session", no_argument,  NULL, 's' },
	{ "unix",    optional_argument, NULL, 'u' },
	{ "daemon",  optional_argument, NULL, 'd' },
	{ "emulator", optional_argument, NULL, 'l' },
	{ "monitor", no_argument,       NULL, 'm' },
	{ "qemu",    required_argument, NULL, 'q' },
	{ "qemu-host-cpu", no_argument, NULL, 'H' },
	{ "kernel",  required_argument, NULL, 'k' },
	{ "audio",   optional_argument, NULL, 'A' },
	{ "usb",     required_argument, NULL, 'U' },
	{ "pcie",    required_argument, NULL, 'P' },
	{ "option",  required_argument, NULL, 'o' },
	{ "virtiofs", optional_argument, NULL, 'F' },
	{ "time-travel", no_argument,   NULL, 'T' },
	{ "real-time", no_argument,     NULL, 'R' },
	{ "version", no_argument,       NULL, 'v' },
	{ "help",    no_argument,       NULL, 'h' },
	{ }
};

int main(int argc, char *argv[])
{
	static char kernel_path[PATH_MAX];
	bool virtiofs_auto = true;

	if (getpid() == 1 && getppid() == 0) {
		prepare_sandbox();
		run_tests();

		sync();
		/* Rebooting User Mode Linux starts it again */
		if (is_uml_guest()) {
			uml_unbind_virtio();
			reboot(RB_POWER_OFF);
		} else
			reboot(RB_AUTOBOOT);
		return EXIT_SUCCESS;
	}

	for (;;) {
		int opt;

		opt = getopt_long(argc, argv,
				"au::bd::sl::mq:Hk:A::U:P:o:F::TRvh",
				main_options, NULL);
		if (opt < 0)
			break;

		switch (opt) {
		case 'a':
			run_auto = true;
			break;
		case 'u':
			num_devs = 1;
			if (optarg)
				device_path = optarg;
			break;
		case 'b':
			start_dbus = true;
			break;
		case 's':
			start_dbus_session = true;
			break;
		case 'd':
			start_dbus = true;
			start_daemon = true;
			if (optarg) {
				/* Commas separate QEMU chardev options. */
				if (strchr(optarg, ',')) {
					fprintf(stderr, "Unexpected ',' in "
							"daemon log path "
							"'%s'\n", optarg);
					return EXIT_FAILURE;
				}

				daemon_log_path = optarg;
				daemon_log = true;
			}

			break;
		case 'l':
			num_emulator = optarg ? atoi(optarg) : 1;
			break;
		case 'm':
			start_monitor = true;
			break;
		case 'q':
			qemu_binary = optarg;
			break;
		case 'H':
			qemu_host_cpu = true;
			break;
		case 'k':
			kernel_image = optarg;
			break;
		case 'A':
			audio_server = optarg ? optarg : "/usr/bin/pipewire";
			break;
		case 'U':
			usb_dev = optarg;
			break;
		case 'P':
			pcie_dev = optarg;
			break;
		case 'o':
			if (num_extra_opts >= EXTRA_OPT_MAX) {
				fprintf(stderr, "Too many -o\n");
				return EXIT_FAILURE;
			}
			extra_opts[num_extra_opts++] = optarg;
			break;
		case 'T':
			time_travel = 1;
			break;
		case 'R':
			time_travel = 0;
			break;
		case 'F':
			virtiofs_auto = false;
			if (optarg) {
				if (strcmp(optarg, "no") == 0)
					virtiofsd = NULL;
				else
					virtiofsd = optarg;
			}
			break;
		case 'v':
			printf("%s\n", VERSION);
			return EXIT_SUCCESS;
		case 'h':
			usage();
			return EXIT_SUCCESS;
		default:
			return EXIT_FAILURE;
		}
	}

	if (virtiofs_auto && !check_virtiofsd())
		virtiofsd = NULL;

	if (run_auto) {
		if (argc - optind > 0) {
			fprintf(stderr, "Invalid command line parameters\n");
			return EXIT_FAILURE;
		}
	} else {
		if (argc - optind < 1) {
			fprintf(stderr, "Failed to specify test command\n");
			return EXIT_FAILURE;
		}
	}

	own_binary = argv[0];
	test_argv = argv + optind;
	test_argc = argc - optind;

	if (!find_kernel(kernel_image, kernel_path)) {
		fprintf(stderr, "No kernel image found\n");
		return EXIT_FAILURE;
	}

	kernel_image = kernel_path;

	if (is_uml_kernel(kernel_image)) {
		if (num_devs || usb_dev || pcie_dev || qemu_binary ||
		    qemu_host_cpu || daemon_log) {
			fprintf(stderr, "-u, -U, -P, -q, -H and -d<log_path> "
					"need QEMU, not User Mode Linux\n");
			return EXIT_FAILURE;
		}

		if (time_travel && !uml_has_time_travel()) {
			if (time_travel > 0) {
				fprintf(stderr, "%s has no time travel support "
					"(CONFIG_UML_TIME_TRAVEL_SUPPORT)\n",
					kernel_image);
				return EXIT_FAILURE;
			}

			time_travel = 0;
		}

		printf("Using User Mode Linux kernel %s\n", kernel_image);
		return start_uml();
	}

	if (time_travel > 0) {
		fprintf(stderr, "-T needs a User Mode Linux kernel\n");
		return EXIT_FAILURE;
	}

	if (!qemu_binary) {
		qemu_binary = find_qemu();
		if (!qemu_binary) {
			fprintf(stderr, "No default QEMU binary found\n");
			return EXIT_FAILURE;
		}
	}

	printf("Using QEMU binary %s\n", qemu_binary);
	printf("Using kernel image %s\n", kernel_image);

	return start_qemu();
}
