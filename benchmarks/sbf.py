"""Run at repository root. External compressors and entropy probes are size baselines."""
import csv
import heapq
import subprocess
import sys
import zlib
from collections import Counter
from pathlib import Path


def external(command, data):
    return len(subprocess.check_output(command, input=data))


# Static byte model, shared by both experiments. One pseudocount per symbol.
def tables(sample):
    counts = Counter(sample)
    heap = [(counts[i]+1, [i]) for i in range(256)]
    heapq.heapify(heap)
    lens = [0]*256
    while len(heap)>1:
        a,x = heapq.heappop(heap)
        b,y = heapq.heappop(heap)
        for c in x+y:
            lens[c]+=1
        heapq.heappush(heap,(a+b,x+y))
    freq = [1+3840*counts[i]//len(sample) for i in range(256)]
    freq[0]+=4096-sum(freq)
    start = [sum(freq[:i]) for i in range(256)]
    return lens, freq, start


def entropy(data, model):
    lens,freq,start = model
    # Both streams require the original byte count (4 B) and header (4 B).
    huffman = 8+(sum(lens[c] for c in data)+7)//8
    state = 1<<23
    renorm = bytearray()
    for c in reversed(data):
        f = freq[c]
        while state >= (1<<19)*f:
            renorm.append(state&255)
            state >>= 8
        state = (state//f<<12)+(state%f)+start[c]
    rans = 12+len(renorm)
    inverse = [i for i,f in enumerate(freq) for _ in range(f)]
    for expected in data:
        c = inverse[state&4095]
        assert c==expected
        state = freq[c]*(state>>12)+(state&4095)-start[c]
        while state < (1<<23):
            state = (state<<8)|renorm.pop()
    assert not renorm and state==1<<23
    return huffman,rans


rows = subprocess.check_output(['cargo','run','--quiet','--release','-p','sund-topology','--example','sizes'],text=True)
root = Path('target/sizes')
model = tables((root/'25.raw').read_bytes()[4:])
out = csv.writer(sys.stdout,lineterminator='\n')
out.writerow('nodes header devices xy config links raw sbf json json_zlib huffman rans zstd brotli json_zstd json_brotli encode_us decode_us'.split())
for row in csv.reader(rows.splitlines()):
    n = row[0]
    raw, sbf, text = [(root/f'{n}.{ext}').read_bytes() for ext in ('raw','sbf','json')]
    assert sum(map(int,row[1:6]))==len(raw)
    compressors = [['zstd','-q','-3','-c'],['brotli','-q','5','-c']]
    out.writerow([*row[:6],len(raw),len(sbf),len(text),len(zlib.compress(text)),*entropy(raw[4:],model),
                  *(4+external(cmd,raw[4:]) for cmd in compressors),*(external(cmd,text) for cmd in compressors),*row[6:]])
