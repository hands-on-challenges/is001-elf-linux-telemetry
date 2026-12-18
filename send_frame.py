#!/usr/bin/env python3
"""
Gerador de frames binários sintéticos para o Lab 01 (pktd).
Uso:
  python3 send_frame.py --len 16 --endian little | ./pktd-vuln
  python3 send_frame.py --len 128 --endian little | ./pktd-vuln
  python3 send_frame.py --len 16 --endian big    | ./pktd-hardened
"""
import argparse
import struct
import sys


def main() -> None:
    parser = argparse.ArgumentParser(description="Gera frame binário para o Lab 01 (pktd)")
    parser.add_argument("--len", type=int, default=16, help="Valor do campo len (uint16)")
    parser.add_argument("--endian", choices=["little", "big"], default="little",
                        help="Endianness do campo len no cabeçalho")
    parser.add_argument("--byte", default="A", help="Caractere de preenchimento do payload")
    args = parser.parse_args()

    fmt = "<H" if args.endian == "little" else ">H"
    header = b"PKTD" + struct.pack(fmt, args.len) + b"\x00\x00"
    payload = args.byte.encode("ascii")[:1] * args.len
    sys.stdout.buffer.write(header + payload)


if __name__ == "__main__":
    main()
