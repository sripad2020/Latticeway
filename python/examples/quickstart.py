import sys

import latticeway


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    config, path = sys.argv[1], sys.argv[2]
    with latticeway.Client(config) as client:
        rtt, trust = client.ping()
        print(f"connected, session {client.session_id()}, rtt {rtt:.2f} ms, trust {trust:.1f}")
        receipt = client.send_file(path)
        if receipt["accepted"]:
            print(f"stored as {receipt['stored_name']} ({receipt['bytes']} bytes, receipt verified)")
            return 0
        print(f"rejected: {receipt['message']}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
