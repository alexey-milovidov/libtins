// More stateful libtins components on a capture file: the legacy TCPStreamFollower,
// RSNHandshakeCapturer and WEPDecrypter.
#include <tins/tins.h>
#include <tins/tcp_stream.h>
#include <tins/handshake_capturer.h>
#include <tins/crypto.h>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <vector>

static uint64_t g_sum = 0;

static bool onData(Tins::TCPStream & stream)
{
    for (auto b : stream.client_payload())
        g_sum += b;
    for (auto b : stream.server_payload())
        g_sum += b;
    return true;
}

static bool onEnd(Tins::TCPStream & stream)
{
    g_sum += stream.id();
    return true;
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
        std::vector<Tins::Packet> packets;
        for (int i = 0; i < 2000; ++i)
        {
            Tins::Packet packet = sniffer->next_packet();
            if (!packet)
                break;
            packets.push_back(std::move(packet));
        }
        std::vector<Tins::PDU *> pdus;
        for (auto & packet : packets)
            pdus.push_back(packet.pdu());

        try
        {
            Tins::TCPStreamFollower follower;
            follower.follow_streams(pdus.begin(), pdus.end(), &onData, &onEnd);
        }
        catch (const std::exception &)
        {
        }

        Tins::RSNHandshakeCapturer capturer;
        Tins::Crypto::WEPDecrypter wep;
        wep.add_password("00:01:02:03:04:05", "passw");
        wep.add_password("ff:ff:ff:ff:ff:ff", "passwpasswpas");
        wep.add_password("00:00:00:00:00:00", "p");
        for (Tins::PDU * pdu : pdus)
        {
            try
            {
                capturer.process_packet(*pdu);
            }
            catch (const std::exception &)
            {
            }
            try
            {
                wep.decrypt(*pdu);
            }
            catch (const std::exception &)
            {
            }
        }
        for (const auto & handshake : capturer.handshakes())
            g_sum += handshake.handshake().size();
    }
    catch (const std::exception &)
    {
    }
    return 0;
}
