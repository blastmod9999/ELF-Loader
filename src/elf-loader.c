// SPDX-License-Identifier: BSD-3-Clause

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <elf.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/random.h>

struct load_array {
	void **arr;
	unsigned long long off_size_a;
	unsigned long long aligned_vaddr;
};

int size_of_array(char **arr)
{
	int size = 0;

	while (arr[size] != NULL)
		size++;
	return size;
}

void push_to_stack(void **sp, unsigned long long value, int size)
{
	*sp -= size;
	*(unsigned long long *)(*sp) = value;
}

void push_auxv_entry(void **sp, unsigned long long key, unsigned long long value)
{
	push_to_stack(sp, value, 8);
	push_to_stack(sp, key, 8);
}

void *map_elf(const char *filename)
{
	// This part helps you store the content of the ELF file inside the buffer.
	struct stat st;
	void *file;
	int fd;

	fd = open(filename, O_RDONLY);
	if (fd < 0) {
		perror("open");
		exit(1);
	}

	fstat(fd, &st);

	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED) {
		perror("mmap");
		close(fd);
		exit(1);
	}

	return file;
}

//aliniaza adresa la dim paginii merge si pe 32biti si pe 64
size_t align_size(size_t adress, int page_size)
{
	return page_size * (adress / page_size);
}

void load_and_run(const char *filename, int argc, char **argv, char **envp)
{
	// Contents of the ELF file are in the buffer: elf_contents[x] is the x-th byte of the ELF file.
	void *elf_contents = map_elf(filename);
	//evitam repetitia (unsigned char *)elf_contents la verificare
	unsigned char *elf_byte = (unsigned char *)elf_contents;

	/**
	 * TODO: ELF Header Validation
	 * Validate ELF magic elf_byte - "Not a valid ELF file" + exit code 3 if invalid.
	 * Validate ELF class is 64-bit (ELFCLASS64) - "Not a 64-bit ELF" + exit code 4 if invalid.
	 */

	// printf("%d",elf_byte[3]);
	//"7f E L F tradus in int :)"
	if (elf_byte[0] != 127 || elf_byte[1] != 69 || elf_byte[2] != 76 || elf_byte[3] != 70) {
		fprintf(stderr, "Not a valid ELF file");
		exit(3);
	}

	if (elf_byte[4] != 2) {
		fprintf(stderr, "Not a 64-bit ELF");
		exit(4);
	}
	/**
	 * TODO: Load PT_LOAD segments
	 * For minimal syscall-only binaries.
	 * For each PT_LOAD segment:
	 * - Map the segments in memory. Permissions can be RWX for now.
	 */
	//declaram header si il obtinem elf_contents pe care l transformam
	//in Elf64_Ehdr
	Elf64_Ehdr *e_hdr = (Elf64_Ehdr *)elf_contents;
	Elf64_Phdr *p_hdr = (Elf64_Phdr *)((unsigned long long)elf_contents + e_hdr->e_phoff);
	// elf_check_file(e_hdr);

	// array pt stocare PT_LOAD ne ajuta la mprotect dupa
	struct load_array pt_load = {NULL, 0};
	// nr. de PT_LOAD
	int k = 0;
	// https://man7.org/linux/man-pages/man5/elf.5.html
	for (int i = 0; i < e_hdr->e_phnum; i++) {
		if (p_hdr[i].p_type == PT_LOAD) {

			if (k == 0)
				pt_load.arr = malloc(sizeof(void *));
			else
				pt_load.arr = realloc(pt_load.arr, (k+1) * sizeof(void *));
			// aliniez adresa la dim paginii
			pt_load.aligned_vaddr = align_size(p_hdr[i].p_vaddr, 4096);
			unsigned long long page_offset = p_hdr[i].p_vaddr - pt_load.aligned_vaddr;

			pt_load.off_size_a = p_hdr[i].p_memsz + page_offset;
			//prima data alocam RWX la acest task.
			pt_load.arr[k] = mmap((void *)pt_load.aligned_vaddr, pt_load.off_size_a, PROT_READ | PROT_WRITE | PROT_EXEC,
									MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
			if (pt_load.arr[k] == MAP_FAILED) {
				printf("mmap failed");
				exit(-1);
			}

			memcpy((char *)pt_load.arr[k] + page_offset, (char *)elf_contents + p_hdr[i].p_offset, p_hdr[i].p_filesz);
			k++;
			// pt_load[k++] = segment;
		}
	}

	/**
	 * TODO: Load Memory Regions with Correct Permissions
	 * For each PT_LOAD segment:
	 *	- Set memory permissions according to program header p_flags (PF_R, PF_W, PF_X).
	 *	- Use mprotect() or map with the correct permissions directly using mmap().
	 */
	//folosim mprotect pt setare permisiuni
	//transformam p_flags (bitmask 0-7) in permisiuni mprotect;
	for (int i = 0; i < k; i++) {
		int flags = p_hdr[i].p_flags;

		if (flags == 0)
			mprotect(pt_load.arr[i], pt_load.off_size_a, PROT_NONE);
		else if (flags == PF_X)
			mprotect(pt_load.arr[i], pt_load.off_size_a, PROT_EXEC);
		else if (flags == PF_W)
			mprotect(pt_load.arr[i], pt_load.off_size_a, PROT_WRITE);
		else if (flags == PF_R)
			mprotect(pt_load.arr[i], pt_load.off_size_a, PROT_READ);
		else if (flags == (PF_R | PF_W))
			mprotect(pt_load.arr[i], pt_load.off_size_a, PROT_READ | PROT_WRITE);
		else if (flags == (PF_R | PF_X))
			mprotect(pt_load.arr[i], pt_load.off_size_a, PROT_READ | PROT_EXEC);
		else if (flags == (PF_W | PF_X))
			mprotect(pt_load.arr[i], pt_load.off_size_a, PROT_WRITE | PROT_EXEC);
		else
			mprotect(pt_load.arr[i], pt_load.off_size_a, PROT_READ | PROT_WRITE | PROT_EXEC);
	}

	/**
	 * TODO: Support Static Non-PIE Binaries with libc
	 * Must set up a valid process stack, including:
	 *	- argc, argv, envp
	 *	- auxv vector (with entries like AT_PHDR, AT_PHENT, AT_PHNUM, etc.)
	 * Note: Beware of the AT_RANDOM, AT_PHDR entries, the application will crash if you do not set them up properly.
	 */

	void *sp = NULL;
	struct rlimit limit;
	// obtinem limita superioara a stack ului.
	//https://man7.org/linux/man-pages/man2/getrlimit.2.html
	getrlimit(RLIMIT_STACK, &limit);
	// alocam memorie maxima pt stack
	void *stack = mmap(NULL, limit.rlim_cur, PROT_READ | PROT_WRITE,
					   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (stack == MAP_FAILED) {
		printf("mmap failed");
		exit(-1);
	}

	// Incepem sa construim stack de la adrese mari la adreses mici
	//initial stack pointer este sus de tot. apoi pe parcus scadem
	//cate nbytes pt fiecare valoare pusa pe stack / pointer.
	sp = (char *)stack + limit.rlim_cur;
	void *sp_aux = sp;

	/////////////////////////////////////////////AUXV///////////////////////////////////////////////
	////////////////////////////////////////////////////////////////////////////////////////////////
	/////  punem auxv pe stack , voi respecta ordinea exacta din
	/////  https://man7.org/linux/man-pages/man3/getauxval.3.html
	////////////////////////////////////////////////////////////////////////////////////////////////

	// arhitectura
	char *platform = "x86_64";
	char r_bytes[16];

	//https://www.ibm.com/docs/en/zos/3.1.0?topic=functions-getrandom-obtain-series-random-bytes
	getrandom(r_bytes, 16, 0);
	// Pune random elf_byte pe stack si retinem adresa
	// pt AT_RANDOM
	sp_aux -= 16;
	unsigned char *r_bytes_p = (unsigned char *)sp_aux;

	memcpy(r_bytes_p, r_bytes, 16);

	/////////AT_NULL(0)///////////
	push_auxv_entry(&sp_aux, 0, 0);

	/////////AT_PLATFORM(15)/////////
	push_auxv_entry(&sp_aux, 15, (unsigned long long)platform);

	////////AT_EXECFN(31)///////////
	push_auxv_entry(&sp_aux, 31, (unsigned long long)argv[0]);

	////////AT_RANDOM(25)///////////
	push_auxv_entry(&sp_aux, 25, (unsigned long long)r_bytes_p);

	////////AT_SECURE(23)///////////
	push_auxv_entry(&sp_aux, 23, 0);

	//folosim syscalls sa facem rost de aceste valori
	///https://stackoverflow.com/questions/18079449/is-there-a-system-call-for-obtaining-the-uid-gid-of-a-running-process

	////////AT_EGID(14)///////////
	push_auxv_entry(&sp_aux, 14, getgid());

	////////AT_GID(13)///////////
	push_auxv_entry(&sp_aux, 13, getgid());

	////////AT_EUID(12)///////////
	push_auxv_entry(&sp_aux, 12, getuid());

	////////AT_UID(11)///////////
	push_auxv_entry(&sp_aux, 11, getuid());

	////////AT_ENTRY(9)///////////
	push_auxv_entry(&sp_aux, 9, (unsigned long long)e_hdr->e_entry);

	////////AT_FLAGS(8)///////////
	push_auxv_entry(&sp_aux, 8, 0);

	////////AT_BASE(7)///////////
	push_auxv_entry(&sp_aux, 7, 0);

	////////AT_PHNUM(5)///////////
	push_auxv_entry(&sp_aux, 5, (unsigned long long)e_hdr->e_phnum);

	////////AT_PHENT(4)///////////
	push_auxv_entry(&sp_aux, 4, (unsigned long long)e_hdr->e_phentsize);

	////////AT_PHDR(3)///////////
	push_auxv_entry(&sp_aux, 3, (unsigned long long)((unsigned char *)pt_load.arr[0] + (e_hdr->e_phoff - align_size(e_hdr->e_phoff, 4096))));

	////////AT_CLKTCK(17)///////////
	push_auxv_entry(&sp_aux, 17, 100);

	////////AT_PAGESZ(6)///////////
	push_auxv_entry(&sp_aux, 6, 4096);

	////////AT_HWCAP(16)///////////
	//nu cred ca este necesar

	////////AT_SYSINFO_EHDR(33)////
	//absent pe x86_64 https://man7.org/linux/man-pages/man3/getauxval.3.html



	//////////////////////////////////////////////ENVP-ARGV-ARGC//////////////////////////////////////////////
	//////////////////////////////////////////////////////////////////////////////////////////////////////////

	// delimitator 0 pentru envp
	push_to_stack(&sp_aux, 0, 8);

	/// punem envp in ordine inversa pe stiva //////
	// mai intai aflam nr de elemente pt a putea parcurge invers
	int n_envp = size_of_array(envp);

	for (int i = n_envp-1; i >= 0; i--)
		push_to_stack(&sp_aux, (unsigned long long)envp[i], 8);

	// punem delimitare 0 pentru argv
	push_to_stack(&sp_aux, 0, 8);
	// punem argv pe stack
	// Pentru ca trebuie sa punem pointeri in ordine inversa
	// (construim de sus in jos);

	for (int i = argc - 1; i >= 0; i--)
		push_to_stack(&sp_aux, (unsigned long long)argv[i], 8);

	// punem argc pe stack
	push_to_stack(&sp_aux, (unsigned long long)argc, 8);
	// la final actualizam sp
	sp = (void *)sp_aux;

	/**
	 * TODO: Support Static PIE Executables
	 * Map PT_LOAD segments at a random load base.
	 * Adjust virtual addresses of segments and entry point by load_base.
	 * Stack setup (argc, argv, envp, auxv) same as above.
	 */
	// // TODO: Set the entry point and the stack pointer
	void (*entry)() = (void (*)())e_hdr->e_entry;

	// Transfer control
	__asm__ __volatile__(
			"mov %0, %%rsp\n"
			"xor %%rbp, %%rbp\n"
			"jmp *%1\n"
			:
			: "r"(sp), "r"(entry)
			: "memory"
			);
}

int main(int argc, char **argv, char **envp)
{
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
		exit(1);
	}

	load_and_run(argv[1], argc - 1, &argv[1], envp);
	return 0;
}
