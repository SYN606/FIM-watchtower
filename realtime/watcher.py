import time

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer


class WatchHandler(FileSystemEventHandler):
    def __init__(self, logger):
        self.logger = logger

    def on_any_event(self, event):
        self.logger.warning(f"REALTIME EVENT | {event.event_type} | {event.src_path}")


def start_watch(paths: list[str], logger):
    observer = Observer()
    handler = WatchHandler(logger)
    
    for path in paths:
        observer.schedule(handler, path, recursive=True)
        logger.info(f"Watching {path} in real-time...")
        
    observer.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()

    observer.join()
