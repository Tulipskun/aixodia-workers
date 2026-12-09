-- WebRTC signaling mailbox.
--
-- This table holds SDP offers/answers and trickled ICE candidates only. No
-- application data ever passes through it: once the DataChannel is open the
-- Worker is idle. Messages are short-lived and drained by the recipient.
CREATE TABLE IF NOT EXISTS signals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  recipient TEXT NOT NULL,
  sender TEXT NOT NULL,
  kind TEXT NOT NULL,
  payload TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS signals_recipient_id ON signals(recipient, id);
