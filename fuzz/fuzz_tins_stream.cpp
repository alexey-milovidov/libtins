// libtins's own capture loop and stateful components: a capture file is read with
// FileSniffer::next_packet, every packet goes through IPv4Reassembler and the TCP StreamFollower.
#include <tins/tins.h>
#include <tins/ip_reassembler.h>
#include <tins/tcp_ip/stream_follower.h>
#include <cstdint>
#include <cstdio>
#include <memory>

using Tins::TCPIP::Stream;
using Tins::TCPIP::StreamFollower;

static uint64_t g_sum = 0;

static void onClientData(Stream & stream)
{
    for (auto b : stream.client_payload())
        g_sum += b;
}

static void onServerData(Stream & stream)
{
    for (auto b : stream.server_payload())
        g_sum += b;
}

static void onNewStream(Stream & stream)
{
    stream.client_data_callback(&onClientData);
    stream.server_data_callback(&onServerData);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * input, size_t size)
{
    if (size == 0)
        return 0;
    FILE * f = fmemopen(const_cast<uint8_t *>(input), size, "r");
    if (!f)
        return 0;
    std::unique_ptr<Tins::FileSniffer> sniffer;
    try
    {
        Tins::SnifferConfiguration config;
        sniffer = std::make_unique<Tins::FileSniffer>(f, config);
    }
    catch (const std::exception &)
    {
        fclose(f);
        return 0;
    }
    try
    {
        Tins::IPv4Reassembler reassembler;
        StreamFollower follower;
        follower.new_stream_callback(&onNewStream);
        for (int i = 0; i < 4000; ++i)
        {
            Tins::Packet packet = sniffer->next_packet();
            if (!packet)
                break;
            Tins::PDU & pdu = *packet.pdu();
            try
            {
                if (reassembler.process(pdu) != Tins::IPv4Reassembler::FRAGMENTED)
                    follower.process_packet(packet);
            }
            catch (const std::exception &)
            {
            }
        }
    }
    catch (const std::exception &)
    {
    }
    return 0;
}
