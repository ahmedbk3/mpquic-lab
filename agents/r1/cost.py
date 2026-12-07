"""CPU and memory of R1 and of the relay, sampled every second (report 5.6)."""
import os
import time


class CostSampler:
    def __init__(self, path=None):
        """path: CSV file to write (None = do not sample)."""
        self.file = None
        self.next = 0.0
        self.last_cpu = self.last_rss = None
        if not path:
            return
        try:
            import psutil
        except ImportError:
            return
        self.process = psutil.Process(os.getpid())
        self.process.cpu_percent(None)
        self.file = open(path, "w", encoding="utf-8")
        self.file.write("time_ms,cpu_percent,rss_mb\n")

    def maybe_sample(self):
        if self.file is None or time.monotonic() < self.next:
            return
        self.next = time.monotonic() + 1.0
        self.file.write("%d,%.1f,%.1f\n" % (int(time.time() * 1000),
                                            self.process.cpu_percent(None),
                                            self.process.memory_info().rss / 1e6))
        self.file.flush()

    def close(self):
        if self.file is not None:
            self.file.close()
            self.file = None
