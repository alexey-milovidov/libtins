# Fuzzing harnesses

libFuzzer harnesses for the code of libtins that parses packets and capture files. They are not
part of the CMake build: build the library with the sanitizer flags, then compile a harness against
it by hand.

| Harness | What it does with the input |
|---|---|
| `gen_all_harness.py` (generates `fuzz_tins_all.cpp`) | The first byte selects one of the PDU classes or factory functions, the rest is the buffer it is constructed from. Then every zero-argument getter of every PDU in the chain is called, every option is converted to every type it can be converted to (`tins_extra.h`), and the chain is serialized and cloned. The getters are collected from the headers, so a new class or getter is covered after the harness is generated again. |
| `fuzz_tins_stream.cpp` | The input is a capture file. It is read with `FileSniffer`, and every packet goes through `IPv4Reassembler` and `TCPIP::StreamFollower`. |
| `fuzz_tins_stream2.cpp` | The input is a capture file. Every packet goes through the legacy `TCPStreamFollower`, `RSNHandshakeCapturer` and `WEPDecrypter`. |

## Build

`_GLIBCXX_ASSERTIONS` (or a hardening mode of libc++) makes the checks of the standard containers
abort, which finds accesses that AddressSanitizer does not see, such as `&vector[0]` on an empty
vector. The `alignment` check is off because the library reads unaligned fields on purpose.

```bash
FLAGS="-g -O1 -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize=alignment -fno-sanitize-recover=undefined -D_GLIBCXX_ASSERTIONS"
LINK="-fsanitize=fuzzer,address,undefined -fno-sanitize=alignment -fno-sanitize-recover=undefined"

cmake -S . -B build-fuzz -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
    -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_CXX_FLAGS="$FLAGS" \
    -DLIBTINS_BUILD_SHARED=OFF -DLIBTINS_BUILD_TESTS=OFF -DLIBTINS_BUILD_EXAMPLES=OFF \
    -DLIBTINS_ENABLE_CXX11=ON -DLIBTINS_ENABLE_WPA2=OFF
cmake --build build-fuzz

python3 fuzz/gen_all_harness.py include/tins build-fuzz/fuzz_tins_all.cpp
clang++ -std=c++20 $FLAGS $LINK -Iinclude -Ifuzz build-fuzz/fuzz_tins_all.cpp build-fuzz/lib/libtins.a -lpcap -o build-fuzz/fuzz_tins_all
clang++ -std=c++20 $FLAGS $LINK -Iinclude fuzz/fuzz_tins_stream.cpp build-fuzz/lib/libtins.a -lpcap -o build-fuzz/fuzz_tins_stream
clang++ -std=c++20 $FLAGS $LINK -Iinclude fuzz/fuzz_tins_stream2.cpp build-fuzz/lib/libtins.a -lpcap -o build-fuzz/fuzz_tins_stream2
```

The generated harness needs C++20 (it uses `requires` to call only the getters that a class has).

## Run

```bash
mkdir -p corpus_all
build-fuzz/fuzz_tins_all -max_len=1500 -timeout=20 corpus_all
```

The byte arrays of the unit tests in `tests/src` are a good seed corpus for `fuzz_tins_all` (put
each of them under every selector byte), and small capture files are a seed corpus for the two
capture harnesses.

## Reproducers

`reproducers/` has the inputs of the defects that these harnesses found on 2026-12-08, all fixed in
this branch. `all_*` are inputs of `fuzz_tins_all`, `stream_*` are inputs of `fuzz_tins_stream`:

| Input | Defect |
|---|---|
| `all_dns_name_not_terminated` | `DNS::compose_name` read one byte past the end of the records (CVE-2026-112273) |
| `all_dns_soa_not_terminated` | `DNS::soa_record` ran `strlen` past the end of the buffer (CVE-2026-112274) |
| `all_rsn_unknown_suite` | a value outside of the range of the enum kept in `RSNInformation::CypherSuites` |
| `all_serialize_empty_pdu` | `PDU::serialize` took `&buffer[0]` of an empty vector |
| `stream_fragment_without_payload.pcap` | the same, reached from a packet through `IPv4Reassembler` |

```bash
build-fuzz/fuzz_tins_all fuzz/reproducers/all_*
build-fuzz/fuzz_tins_stream fuzz/reproducers/stream_*
```
