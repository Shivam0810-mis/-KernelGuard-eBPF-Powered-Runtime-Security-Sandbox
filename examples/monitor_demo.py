
import time

print("KernelGuard demo target started.")

try:
    while True:
        print("Target process is running...")
        time.sleep(2)
except KeyboardInterrupt:
    print("Target process stopped.")
