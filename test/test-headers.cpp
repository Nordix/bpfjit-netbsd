/* Copyright (c) 2026, Ericsson Software Technology
 *
 * Copying and distribution of this file, with or without modification,
 * are permitted in any medium without royalty provided the copyright
 * notice and this notice are preserved.  This file is offered as-is,
 * without any warranty. */

/*
 * Compile-only check that net/bpf.h and libpcap's headers can be used
 * together from C++ in either include order. Build with NET_BPF_FIRST
 * defined to include net/bpf.h before pcap/pcap.h.
 */

#include <stdint.h>
#include <sys/types.h>

#ifdef NET_BPF_FIRST
#include <net/bpf.h>
#include <pcap/pcap.h>
#else
#include <pcap/pcap.h>
#include <net/bpf.h>
#endif
#include <net/bpfjit.h>

/* Uses declarations from both headers, with C linkage. */
int check_headers(const struct bpf_insn *insns, int count) {
    bpfjit_func_t code = bpfjit_generate_code(NULL, insns, count);
    bpfjit_free_code(code);
    return bpf_validate(insns, count);
}
