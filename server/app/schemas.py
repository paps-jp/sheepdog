"""Pydantic schemas for the agent-facing JSON API (strict input validation)."""
from typing import Any, Optional

from pydantic import BaseModel, Field


class EnrollIn(BaseModel):
    token: str = Field(min_length=8, max_length=128)
    hostname: str = Field(default="", max_length=255)
    os: str = Field(default="", max_length=120)
    version: str = Field(default="", max_length=40)
    user: str = Field(default="", max_length=80)   # Windows user name of the logged-on person
    hw: str = Field(default="", max_length=64)     # which machine this is (devices.py); "" = does not say
    os_id: str = Field(default="", max_length=64)
    # what the person agreed to in the setup window; "" = no window (scripted roll-out, an older version)
    terms: str = Field(default="", max_length=20)  # the version of the licence
    share: str = Field(default="", max_length=1)   # one person's own PC: "help improve detection" 1 / 0


class StartIn(BaseModel):
    id: str = Field(min_length=64, max_length=64)  # SHA-256 of the secret the setup window holds (routes/start.py)


class EnrollOut(BaseModel):
    agent_id: int
    agent_key: str


class AlertIn(BaseModel):
    time: str = Field(default="", max_length=40)
    host: str = Field(default="", max_length=255)
    rule_id: str = Field(default="", max_length=120)
    title: str = Field(default="", max_length=255)
    level: str = Field(default="", max_length=20)
    category: str = Field(default="", max_length=40)
    event_id: int = Field(default=0, ge=0, le=2147483647)
    private: bool = False       # for the console only (agents from 1.0.2.32 on)
    act: int = 0                # what sheepdog did about the program: 1 = ended it, 2 = could not (agents from 1.0.3.6 on); 3 = kept a script from running and ended the program, 4 = the script only
    fields: dict[str, Any] = Field(default_factory=dict)


class AlertsIn(BaseModel):
    alerts: list[AlertIn] = Field(default_factory=list)


class HeartbeatIn(BaseModel):
    version: str = Field(default="", max_length=40)
    sensor: str = Field(default="", max_length=16)   # kernel | sysmon | none
    isolated: Optional[bool] = None                  # cut off from the network right now; absent = does not say
    rules: str = Field(default="", max_length=64)    # the issue of the rules in use; "" = does not say
    update: str = Field(default="", max_length=64)   # why its last update did not work (rollout.NOTES); "" = fine
    hw: str = Field(default="", max_length=64)       # which machine this is (devices.py); "" = does not say
    os_id: str = Field(default="", max_length=64)
    netpolicy: Optional[int] = None                  # 1 = knows the rule about unknown devices (netpolicy.py)
    gate: Optional[int] = None                       # 1 = can stop a script before it runs (gateallow.py)
    settled: Optional[int] = None                    # say what became of this PC's notices: 1 = which are settled, 2 = every one, with when, 3 = ...and "e", "d" (attention.settled)


class UpdatesIn(BaseModel):
    # a PC used without registering asks for updates: this is all it says (routes/api.py updates())
    version: str = Field(default="", max_length=40)
    rules: str = Field(default="", max_length=64)


class DiagIn(BaseModel):
    # the agent's own state and the end of its own log, as lines of text
    report: str = Field(default="", max_length=24000)


class ShareIn(BaseModel):
    use: str = Field(max_length=1)     # "1" = support may look at what was found, "0" = not


class PurposeIn(BaseModel):
    use: str = Field(max_length=1)     # what the PC is mainly used for: "1".."3" (purpose.py), "0" = not now


class CommandResultIn(BaseModel):
    state: str = Field(default="done", max_length=16)     # done|failed
    result: str = Field(default="", max_length=255)


class CommandDataIn(BaseModel):
    # what a PC found in its own record for a "journal" command (app/journal.py cleans the lines)
    oldest: int = Field(default=0, ge=0, le=99999999999)
    scanned: int = Field(default=0, ge=0, le=2147483647)
    matched: int = Field(default=0, ge=0, le=2147483647)
    events: list[Any] = Field(default_factory=list, max_length=2000)


class CommandOut(BaseModel):
    id: int
    kind: str
    args: str
