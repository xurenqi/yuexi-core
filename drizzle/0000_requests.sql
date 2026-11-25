CREATE TABLE requests (
  id TEXT PRIMARY KEY,
  owner TEXT NOT NULL,
  request_key TEXT NOT NULL,
  operation TEXT NOT NULL,
  conversation TEXT NOT NULL,
  digest TEXT NOT NULL,
  submitted INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  state TEXT NOT NULL,
  body TEXT,
  answer TEXT,
  UNIQUE(owner, request_key)
);
--> statement-breakpoint
CREATE INDEX requests_queue ON requests(state, submitted);
--> statement-breakpoint
CREATE INDEX requests_history ON requests(owner, conversation, submitted);
