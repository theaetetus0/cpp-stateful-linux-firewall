#pragma once

#include "packet.h"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <linux/netfilter.h>
#include <sys/socket.h>
#include <libnetfilter_queue/libnetfilter_queue.h>

using Decide = std::function<bool(const Packet&, bool outgoing)>;

inline int on_queued(nfq_q_handle* q, nfgenmsg*, nfq_data* msg, void* user) {
    auto* hdr = nfq_get_msg_packet_hdr(msg);
    if (!hdr) return 0;
    uint32_t id = ntohl(hdr->packet_id);
    bool outgoing = hdr->hook == NF_INET_LOCAL_OUT;

    unsigned char* data = nullptr;
    int len = nfq_get_payload(msg, &data);

    bool ok = false;
    if (len > 0) {
        if (auto p = parse_ipv4(data, len)) {
            ok = (*static_cast<Decide*>(user))(*p, outgoing);
        }
    }

    return nfq_set_verdict(q, id, ok ? NF_ACCEPT : NF_DROP, 0, nullptr);
}

inline void run_queue(uint16_t number, Decide decide) {
    nfq_handle* h = nfq_open();
    if (!h) {
        perror("nfq_open");
        exit(1);
    }

    nfq_q_handle* q = nfq_create_queue(h, number, on_queued, &decide);
    if (!q) {
        perror("nfq_create_queue (are you root?)"); 
        exit(1);
    }
    nfq_set_mode(q, NFQNL_COPY_PACKET, 0xffff);

    alignas(8) char buf[65536 + 4096];

    while (true) {
        int n = recv(nfq_fd(h), buf, sizeof buf, 0);

        if (n >= 0) {
            nfq_handle_packet(h, buf, n);
        } else if (errno != ENOBUFS && errno != EINTR) {
            break;
        }
    }

    nfq_destroy_queue(q);
    nfq_close(h);
}