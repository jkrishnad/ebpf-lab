# Fake Votor threads for testing tp-votor-wait without a validator.
# Starts 2 threads named like Agave's vote threads:
#   solVotorTest0 works 0.1 ms per loop, solVotorTest1 works 1 ms per loop, both sleep 5 ms.
# Usage: python3 scripts/fake_votor.py [seconds]   (default 60)
import ctypes, sys, threading, time

libc = ctypes.CDLL("libc.so.6")

def worker(n, busy_ms):
    libc.prctl(15, f"solVotorTest{n}".encode(), 0, 0, 0)  # 15 = PR_SET_NAME
    while True:
        end = time.perf_counter() + busy_ms / 1000
        while time.perf_counter() < end:
            pass  # do some work on the CPU
        time.sleep(0.005)

for n, busy in enumerate([0.1, 1.0]):
    threading.Thread(target=worker, args=(n, busy), daemon=True).start()
time.sleep(float(sys.argv[1]) if len(sys.argv) > 1 else 60)
