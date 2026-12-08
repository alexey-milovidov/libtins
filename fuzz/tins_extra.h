// Extra exercise for the broad libtins harness: typed option conversions, IPv6 extension header
// conversions, DNS SOA records.
#pragma once
#include <tins/tins.h>
#include <cstdint>
#include <exception>
#include <string>
#include <utility>
#include <vector>

#define TRY(expr)                           \
    try                                     \
    {                                       \
        auto value = (expr);                \
        (void)value;                        \
    }                                       \
    catch (const std::exception &)          \
    {                                       \
    }

/// Every typed conversion that pdu_option.h offers, on one option.
template <class Opt>
static void convertAll(const Opt & opt)
{
    TRY(opt.template to<uint8_t>())
    TRY(opt.template to<int8_t>())
    TRY(opt.template to<uint16_t>())
    TRY(opt.template to<uint32_t>())
    TRY(opt.template to<uint64_t>())
    TRY(opt.template to<Tins::HWAddress<6>>())
    TRY(opt.template to<Tins::IPv4Address>())
    TRY(opt.template to<Tins::IPv6Address>())
    TRY(opt.template to<std::string>())
    TRY(opt.template to<std::vector<float>>())
    TRY(opt.template to<std::vector<uint8_t>>())
    TRY(opt.template to<std::vector<uint16_t>>())
    TRY(opt.template to<std::vector<uint32_t>>())
    TRY(opt.template to<std::vector<Tins::IPv4Address>>())
    TRY(opt.template to<std::vector<Tins::IPv6Address>>())
    TRY((opt.template to<std::vector<std::pair<uint8_t, uint8_t>>>()))
    TRY((opt.template to<std::pair<uint8_t, uint8_t>>()))
    TRY((opt.template to<std::pair<uint16_t, uint32_t>>()))
    TRY((opt.template to<std::pair<uint32_t, uint32_t>>()))
    (void)opt.length_field();
}

template <class T>
static void exerciseOptions(const T & obj)
{
    if constexpr (requires { obj.options().begin(); })
    {
        for (const auto & opt : obj.options())
            convertAll(opt);
    }
    if constexpr (requires { obj.tags().begin(); })
    {
        for (const auto & opt : obj.tags())
            convertAll(opt);
    }
}

static void exerciseIPv6Headers(const Tins::IPv6 & ipv6)
{
    for (const auto & header : ipv6.headers())
    {
        convertAll(header);
        TRY(Tins::IPv6::hop_by_hop_header::from_extension_header(header))
        TRY(Tins::IPv6::destination_routing_header::from_extension_header(header))
        TRY(Tins::IPv6::routing_header::from_extension_header(header))
        TRY(Tins::IPv6::fragment_header::from_extension_header(header))
    }
}

static void exerciseDNSRecords(const Tins::DNS & dns)
{
    try
    {
        for (const auto & section : {dns.answers(), dns.authority(), dns.additional()})
        {
            for (const auto & resource : section)
            {
                try
                {
                    Tins::DNS::soa_record soa(resource);
                    (void)soa.mname();
                }
                catch (const std::exception &)
                {
                }
            }
        }
    }
    catch (const std::exception &)
    {
    }
}
