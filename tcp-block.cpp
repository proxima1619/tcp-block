#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pcap.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>

#pragma pack(push, 1)
struct Mac {
    uint8_t v[6];
};

struct Ethernet {
    Mac dmac;
    Mac smac;
    uint16_t type;
};

struct IPv4 {
    uint8_t vhl;
    uint8_t tos;
    uint16_t len;
    uint16_t id;
    uint16_t off;
    uint8_t ttl;
    uint8_t proto;
    uint16_t sum;
    uint32_t sip;
    uint32_t dip;
};

struct TCP {
    uint16_t sport;
    uint16_t dport;
    uint32_t seq;
    uint32_t ack;
    uint8_t hlen;
    uint8_t flags;
    uint16_t win;
    uint16_t sum;
    uint16_t urp;
};

struct PseudoHeader {
    uint32_t sip;
    uint32_t dip;
    uint8_t zero;
    uint8_t proto;
    uint16_t len;
};
#pragma pack(pop)

Mac myMac;

void usage() {
    printf("syntax : tcp-block <interface> <pattern>\n");
    printf("sample : tcp-block wlan0 \"Host: test.gilgil.net\"\n");
}

bool getMyMac(const char* dev) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return false;

    ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, dev, IFNAMSIZ - 1);

    if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) {
        close(fd);
        return false;
    }

    memcpy(myMac.v, ifr.ifr_hwaddr.sa_data, 6);
    close(fd);
    return true;
}

uint16_t checksum(const void* data, int len) {
    const uint8_t* p = (const uint8_t*)data;
    uint32_t sum = 0;

    while (len > 1) {
        uint16_t word;
        memcpy(&word, p, 2);
        sum += ntohs(word);
        p += 2;
        len -= 2;
    }

    if (len == 1) sum += (*p) << 8;

    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }

    return htons((uint16_t)(~sum));
}

uint16_t tcpChecksum(IPv4* ip, TCP* tcp, const uint8_t* data, int dataLen) {
    uint8_t buf[1500];
    PseudoHeader pseudo;
    int tcpLen = sizeof(TCP) + dataLen;

    pseudo.sip = ip->sip;
    pseudo.dip = ip->dip;
    pseudo.zero = 0;
    pseudo.proto = 6;
    pseudo.len = htons(tcpLen);

    memcpy(buf, &pseudo, sizeof(pseudo));
    memcpy(buf + sizeof(pseudo), tcp, sizeof(TCP));
    if (dataLen > 0) {
        memcpy(buf + sizeof(pseudo) + sizeof(TCP), data, dataLen);
    }

    return checksum(buf, sizeof(pseudo) + tcpLen);
}

int seqPlus(TCP* tcp, int dataLen) {
    int n = dataLen;
    if (tcp->flags & 0x02) n++;
    if (tcp->flags & 0x01) n++;
    return n;
}

bool findPattern(uint8_t* data, int dataLen, char* pattern) {
    int patternLen = strlen(pattern);
    if (patternLen == 0 || dataLen < patternLen) return false;

    for (int i = 0; i <= dataLen - patternLen; i++) {
        if (memcmp(data + i, pattern, patternLen) == 0) return true;
    }

    return false;
}

void forwardRst(pcap_t* handle, Ethernet* orgEth, IPv4* orgIp, TCP* orgTcp, int dataLen) {
    uint8_t packet[sizeof(Ethernet) + sizeof(IPv4) + sizeof(TCP)];
    memset(packet, 0, sizeof(packet));

    Ethernet* eth = (Ethernet*)packet;
    IPv4* ip = (IPv4*)(packet + sizeof(Ethernet));
    TCP* tcp = (TCP*)(packet + sizeof(Ethernet) + sizeof(IPv4));

    eth->dmac = orgEth->dmac;
    eth->smac = myMac;
    eth->type = htons(0x0800);

    ip->vhl = 0x45;
    ip->len = htons(sizeof(IPv4) + sizeof(TCP));
    ip->id = orgIp->id;
    ip->ttl = orgIp->ttl;
    ip->proto = 6;
    ip->sip = orgIp->sip;
    ip->dip = orgIp->dip;
    ip->sum = 0;
    ip->sum = checksum(ip, sizeof(IPv4));

    tcp->sport = orgTcp->sport;
    tcp->dport = orgTcp->dport;
    tcp->seq = htonl(ntohl(orgTcp->seq) + seqPlus(orgTcp, dataLen));
    tcp->ack = orgTcp->ack;
    tcp->hlen = (sizeof(TCP) / 4) << 4;
    tcp->flags = 0x14;
    tcp->win = 0;
    tcp->sum = 0;
    tcp->sum = tcpChecksum(ip, tcp, nullptr, 0);

    pcap_sendpacket(handle, packet, sizeof(packet));
}

void backwardFin(int raw, IPv4* orgIp, TCP* orgTcp, int dataLen) {
    const char msg[] = "HTTP/1.0 302 Redirect\r\nLocation: http://warning.or.kr\r\n\r\n";
    int msgLen = strlen(msg);
    int packetLen = sizeof(IPv4) + sizeof(TCP) + msgLen;
    uint8_t packet[1500];
    memset(packet, 0, sizeof(packet));

    IPv4* ip = (IPv4*)packet;
    TCP* tcp = (TCP*)(packet + sizeof(IPv4));
    uint8_t* data = packet + sizeof(IPv4) + sizeof(TCP);
    memcpy(data, msg, msgLen);

    ip->vhl = 0x45;
    ip->len = htons(packetLen);
    ip->id = orgIp->id;
    ip->ttl = 128;
    ip->proto = 6;
    ip->sip = orgIp->dip;
    ip->dip = orgIp->sip;
    ip->sum = 0;
    ip->sum = checksum(ip, sizeof(IPv4));

    tcp->sport = orgTcp->dport;
    tcp->dport = orgTcp->sport;
    tcp->seq = orgTcp->ack;
    tcp->ack = htonl(ntohl(orgTcp->seq) + seqPlus(orgTcp, dataLen));
    tcp->hlen = (sizeof(TCP) / 4) << 4;
    tcp->flags = 0x11;
    tcp->win = 0;
    tcp->sum = 0;
    tcp->sum = tcpChecksum(ip, tcp, data, msgLen);

    sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = ip->dip;

    sendto(raw, packet, packetLen, 0, (sockaddr*)&addr, sizeof(addr));
}

int main(int argc, char* argv[]) {
    if (argc != 3) {
        usage();
        return 1;
    }

    char* dev = argv[1];
    char* pattern = argv[2];

    if (!getMyMac(dev)) {
        printf("get my mac error\n");
        return 1;
    }

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_open_live(dev, BUFSIZ, 1, 1, errbuf);
    if (handle == nullptr) {
        printf("pcap_open_live error %s\n", errbuf);
        return 1;
    }

    int raw = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    int one = 1;
    setsockopt(raw, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one));

    while (true) {
        pcap_pkthdr* header;
        const uint8_t* packet;
        int res = pcap_next_ex(handle, &header, &packet);
        if (res == 0) continue;
        if (res < 0) break;

        if (header->caplen < sizeof(Ethernet) + sizeof(IPv4) + sizeof(TCP)) continue;

        Ethernet* eth = (Ethernet*)packet;
        if (ntohs(eth->type) != 0x0800) continue;

        IPv4* ip = (IPv4*)(packet + sizeof(Ethernet));
        int ipLen = (ip->vhl & 0x0f) * 4;
        if ((ip->vhl >> 4) != 4) continue;
        if (ip->proto != 6) continue;
        if (header->caplen < sizeof(Ethernet) + ipLen + sizeof(TCP)) continue;

        TCP* tcp = (TCP*)((uint8_t*)ip + ipLen);
        int tcpLen = (tcp->hlen >> 4) * 4;
        if (tcpLen < (int)sizeof(TCP)) continue;
        if (ntohs(tcp->sport) != 80 && ntohs(tcp->dport) != 80) continue;

        int ipTotalLen = ntohs(ip->len);
        int dataLen = ipTotalLen - ipLen - tcpLen;
        if (dataLen <= 0) continue;
        if (header->caplen < sizeof(Ethernet) + ipLen + tcpLen + dataLen) continue;

        uint8_t* data = (uint8_t*)tcp + tcpLen;
        if (!findPattern(data, dataLen, pattern)) continue;

        printf("blocked\n");
        fflush(stdout);
        forwardRst(handle, eth, ip, tcp, dataLen);
        backwardFin(raw, ip, tcp, dataLen);
    }

    close(raw);
    pcap_close(handle);
    return 0;
}
