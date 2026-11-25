CREATE TABLE bridge_health (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  last_poll INTEGER NOT NULL DEFAULT 0
);
