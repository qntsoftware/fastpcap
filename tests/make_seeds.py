"""Write seed captures (all supported container formats) for fuzzing: python3 tests/make_seeds.py OUTDIR"""
import os, sys
sys.path.insert(0, os.path.dirname(__file__))
import pcapgen as g

out = sys.argv[1] if len(sys.argv) > 1 else "seeds"
os.makedirs(out, exist_ok=True)
fr = g.sample_frames()
g.write_pcap(f"{out}/usec_le.pcap", fr)
g.write_pcap(f"{out}/nsec_be.pcap", fr, nano=True, big=True)
g.write_pcapng(f"{out}/usec.pcapng", fr)
g.write_pcapng(f"{out}/nsec.pcapng", fr, tsresol=9)
