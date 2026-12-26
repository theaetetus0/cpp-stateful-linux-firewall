#pragma once

#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>

struct Packet {
    uint32_t src = 0, dst = 0;
    uint16_t sport = 0, dport = 0;
    uint8_t proto = 0;
    bool syn = false, ack = false, fin = false, rst = false;
};

inline std::optional<Packet> parse_ipv4(const uint8_t* data, size_t len) {

    if (len < sizeof(iphdr)) return std::nullopt;

    iphdr ip;
    std::memcpy(&ip, data, sizeof ip);
    size_t iphdr_len = ip.ihl * 4;
    if (ip.version != 4 || iphdr_len < 20 || len < iphdr_len) return std::nullopt;
    if (ntohs(ip.frag_off) & 0x1FFF) return std::nullopt;

    Packet p;
    p.src = ntohl(ip.saddr);
    p.dst = ntohl(ip.daddr);
    p.proto = ip.protocol;

    const uint8_t* l4 = data + iphdr_len;
    size_t l4_len = len - iphdr_len;

    if (p.proto == IPPROTO_TCP) {
        if (l4_len < sizeof(tcphdr)) return std::nullopt;

        tcphdr tcp;
        std::memcpy(&tcp, l4, sizeof tcp);
        size_t tcphdr_len = tcp.doff * 4;
        if (tcphdr_len < 20 || l4_len < tcphdr_len) return std::nullopt;

        p.sport = ntohs(tcp.source);
        p.dport = ntohs(tcp.dest);
        p.syn = tcp.syn;
        p.ack = tcp.ack;
        p.fin = tcp.fin;
        p.rst = tcp.rst;
    
    } else if (p.proto == IPPROTO_UDP) {
        if (l4_len < sizeof(udphdr)) return std::nullopt;

        udphdr udp;
        std::memcpy(&udp, l4, sizeof udp);
        size_t udp_len = ntohs(udp.len);
        if (udp_len < 8 || l4_len < udp_len) return std::nullopt;

        p.sport = ntohs(udp.source);
        p.dport = ntohs(udp.dest);
    }

    return p;
    
}

inline std::string ip_str(uint32_t host_order) {
    in_addr addr;
    addr.s_addr = htonl(host_order);

    char buf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &addr, buf, sizeof buf);

    return buf;
}

inline std::string describe(const Packet& p) {
    std::string name = p.proto == 6 ? "TCP" : p.proto == 17 ? "UDP" 
                    : p.proto == 1 ? "ICMP" : "protocol " + std::to_string(p.proto);

    return name + " " + ip_str(p.src) + ":" + std::to_string(p.sport) + " -> "
        + ip_str(p.dst) + ":" + std::to_string(p.dport);
}