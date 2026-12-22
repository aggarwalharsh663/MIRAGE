"""Make the tool process believe it is a different date (used by Trigger Hunter)."""
import datetime as dt
import time


def set_date(text):
    """text like "2027-04-01". Patches time and datetime in THIS process only."""
    real_time, real_date, real_datetime = time.time, dt.date, dt.datetime
    offset = real_datetime.fromisoformat(text + "T12:00:00").timestamp() - real_time()
    real_localtime, real_gmtime, real_strftime = time.localtime, time.gmtime, time.strftime

    def fake_time():
        return real_time() + offset

    class FakeDate(real_date):
        @classmethod
        def today(cls):
            return cls.fromtimestamp(fake_time())

    class FakeDateTime(real_datetime):
        @classmethod
        def now(cls, tz=None):
            return cls.fromtimestamp(fake_time(), tz)

        @classmethod
        def today(cls):
            return cls.now()

        @classmethod
        def utcnow(cls):
            return cls.now(dt.timezone.utc).replace(tzinfo=None)

    time.time = fake_time
    time.time_ns = lambda: int(fake_time() * 1e9)
    time.localtime = lambda s=None: real_localtime(fake_time() if s is None else s)
    time.gmtime = lambda s=None: real_gmtime(fake_time() if s is None else s)
    time.strftime = lambda fmt, t=None: real_strftime(fmt, time.localtime() if t is None else t)
    dt.date, dt.datetime = FakeDate, FakeDateTime
