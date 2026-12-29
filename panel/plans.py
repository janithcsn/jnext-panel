"""Shared billing rules. Calendar cutoffs are the first blocked day, UTC."""
from datetime import date, datetime, timezone
import time
from typing import Optional
from pydantic import BaseModel, Field, field_validator, model_validator

GIB = 1 << 30


def cutoff(day):
    if not day:
        return 0
    return int(datetime.fromisoformat(day).replace(tzinfo=timezone.utc).timestamp()) * 1000


def status(row, now=None):
    if not row['enable']:
        return 'Locked'
    now = int(time.time()*1000) if now is None else now
    end = row['expiry_time'] if 'expiry_time' in row.keys() else cutoff(row['expiry_date'])
    if end and end <= now:
        return 'Expired'
    if row['limit_gb'] and row['up'] + row['down'] >= int(row['limit_gb'] * GIB):
        return 'Quota used'
    return 'Active'


class Plan(BaseModel):
    limit_gb: Optional[float] = Field(None, ge=0, le=10000000, allow_inf_nan=False)
    expiry_date: Optional[str] = None
    note: Optional[str] = Field(None, max_length=1000)
    enable: Optional[bool] = None

    @field_validator('limit_gb')
    @classmethod
    def valid_quota(cls, v):
        if v and v*GIB < 1:
            raise ValueError('Quota must be at least one byte or zero for unlimited')
        return v

    @field_validator('expiry_date')
    @classmethod
    def valid_day(cls, v):
        if v:
            day = date.fromisoformat(v)
            if day.isoformat() != v or day.year < 1971:
                raise ValueError('Use YYYY-MM-DD from 1971 onwards')
        return v


class ClientUpdateReq(Plan):
    ip_limit: Optional[int] = Field(None, ge=0)
    expiry_days: Optional[int] = Field(None, ge=0, le=365000)

    @model_validator(mode='after')
    def check_date(self):
        if self.expiry_date is not None and self.expiry_days is not None:
            raise ValueError('Choose either a date or validity days')
        return self

    def expiry(self, current):
        if self.expiry_date is not None:
            return cutoff(self.expiry_date)
        if self.expiry_days is None:
            return current
        return int((time.time()+86400*self.expiry_days)*1000) if self.expiry_days else 0


class ClientReq(ClientUpdateReq):
    inbound_id: int
    email: str
    uuid: str = ''
    flow: str = ''

    def initial_expiry(self):
        return self.expiry(int((time.time()+30*86400)*1000))


class SSHUpdate(Plan):
    max_logins: Optional[int] = Field(None, ge=1, le=1000)
    password: Optional[str] = Field(None, min_length=8, max_length=128, pattern=r'^[^:\x00-\x1f\x7f]+$')


class SSHCreate(SSHUpdate):
    username: str = Field(pattern=r'^[a-zA-Z_][a-zA-Z0-9_-]{2,23}$')
    password: str = Field(min_length=8, max_length=128, pattern=r'^[^:\x00-\x1f\x7f]+$')
