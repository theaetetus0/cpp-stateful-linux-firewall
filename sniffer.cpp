#include <pcap/pcap.h>
#include <iostream>
#include "packet.h"

constexpr int ETHERNET_HEADER = 14;

void on_packet(u_char*, const pcap_pkthdr* h, const u_char* bytes) {
    if (h->caplen < ETHERNET_HEADER) return;

    uint16_t ethertype = (bytes[12] << 8) | bytes[13];
    if (ethertype != 0x0800) return;

    if (auto p = parse_ipv4(bytes + ETHERNET_HEADER, h->caplen - ETHERNET_HEADER)) {
        std::cout << describe(*p)
                    << (p->syn ? " [SYN]" : "")
                    << (p->ack ? " [ACK]" : "")
                    << (p->fin ? " [FIN]" : "")
                    << (p->rst ? " [RST]" : "")
                    << "\n" << std::flush;
    }
}

int main(int argc, char** argv) {
    if (argc < 2) { std::cerr << "usage: sniffer <interface> [filter]\n"; return 1; }

    char err[PCAP_ERRBUF_SIZE];
    pcap_t* cap = pcap_open_live(argv[1], 65535, 1, 100, err);

    if (!cap) { std::cerr << err << "\n"; return 1; }

    if (pcap_datalink(cap) != DLT_EN10MB) { std::cerr << "not Ethernet\n"; return 1; }

    if (argc > 2) {
        bpf_program prog;

        if (pcap_compile(cap, &prog, argv[2], 1, PCAP_NETMASK_UNKNOWN) < 0 ||
            pcap_setfilter(cap, &prog) < 0) { std::cerr << pcap_geterr(cap) << "\n"; return 1; }
        
        pcap_freecode(&prog);
    }

    pcap_loop(cap, -1, on_packet, nullptr);
    pcap_close(cap);
}