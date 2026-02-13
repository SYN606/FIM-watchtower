from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import time


class WatchHandler(FileSystemEventHandler):
    def __init__(self, logger):
        self.logger = logger

    def on_any_event(self, event):
        self.logger.warning(f"REALTIME EVENT | {event.event_type} | {event.src_path}")


def start_watch(path: str, logger):
    observer = Observer()
    handler = WatchHandler(logger)
    observer.schedule(handler, path, recursive=True)
    observer.start()

    logger.info(f"Watching {path} in real-time...")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()

    observer.join()
