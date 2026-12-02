CREATE TABLE IF NOT EXISTS clock (id INTEGER PRIMARY KEY CHECK(id=1), tick INTEGER NOT NULL) STRICT;
INSERT OR IGNORE INTO clock VALUES (1,0);
CREATE TABLE IF NOT EXISTS item (
  code TEXT PRIMARY KEY, title TEXT NOT NULL, head INTEGER NOT NULL DEFAULT 0,
  frozen INTEGER NOT NULL DEFAULT 0 CHECK(frozen IN (0,1))
) STRICT;
CREATE TABLE IF NOT EXISTS staff (
  name TEXT PRIMARY KEY, role TEXT NOT NULL CHECK(role IN ('restorer','reviewer','curator')),
  enabled INTEGER NOT NULL CHECK(enabled IN (0,1))
) STRICT;
CREATE TABLE IF NOT EXISTS blob (
  digest TEXT PRIMARY KEY, length INTEGER NOT NULL, held INTEGER NOT NULL DEFAULT 0 CHECK(held IN (0,1)),
  restricted INTEGER NOT NULL DEFAULT 0 CHECK(restricted IN (0,1)),
  introduced INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS revision (
  item TEXT NOT NULL REFERENCES item(code), number INTEGER NOT NULL, parent INTEGER NOT NULL,
  identity TEXT NOT NULL, submitted_by TEXT NOT NULL REFERENCES staff(name), tick INTEGER NOT NULL,
  reason TEXT NOT NULL, fingerprint TEXT NOT NULL,
  PRIMARY KEY(item,number), UNIQUE(item,identity)
) STRICT;
CREATE TABLE IF NOT EXISTS material (
  item TEXT NOT NULL, revision INTEGER NOT NULL, path TEXT NOT NULL, classification TEXT NOT NULL,
  digest TEXT NOT NULL REFERENCES blob(digest), derived_from TEXT, display TEXT NOT NULL,
  PRIMARY KEY(item,revision,path),
  FOREIGN KEY(item,revision) REFERENCES revision(item,number),
  FOREIGN KEY(item,revision,derived_from) REFERENCES material(item,revision,path) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE INDEX IF NOT EXISTS material_by_blob ON material(digest,item,revision);
CREATE TABLE IF NOT EXISTS packet (
  id TEXT PRIMARY KEY, item TEXT NOT NULL, revision INTEGER NOT NULL,
  audience TEXT NOT NULL CHECK(audience IN ('classroom','archive')),
  requested_by TEXT NOT NULL REFERENCES staff(name), reviewed_by TEXT REFERENCES staff(name),
  requested_at INTEGER NOT NULL, reviewed_at INTEGER, until INTEGER NOT NULL,
  label TEXT NOT NULL, selection TEXT NOT NULL, fingerprint TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('pending','approved','revoked','rejected')),
  FOREIGN KEY(item,revision) REFERENCES revision(item,number),
  CHECK(reviewed_by IS NULL OR reviewed_by <> requested_by)
) STRICT;
CREATE INDEX IF NOT EXISTS packets_by_item ON packet(item,state);
CREATE TABLE IF NOT EXISTS export (
  id TEXT PRIMARY KEY, packet TEXT NOT NULL REFERENCES packet(id), actor TEXT NOT NULL REFERENCES staff(name),
  state TEXT NOT NULL CHECK(state IN ('queued','ready','withdrawn')),
  created_at INTEGER NOT NULL, completed_at INTEGER, digest TEXT, length INTEGER,
  CHECK((digest IS NULL) = (length IS NULL))
) STRICT;
CREATE INDEX IF NOT EXISTS exports_by_packet ON export(packet,state);
CREATE TABLE IF NOT EXISTS condition (
  id INTEGER PRIMARY KEY, digest TEXT NOT NULL REFERENCES blob(digest), opened INTEGER NOT NULL,
  reason TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('open','closed')), closed INTEGER,
  opened_by TEXT NOT NULL REFERENCES staff(name),
  inventory_reference TEXT, cleared_by TEXT REFERENCES staff(name)
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS active_condition ON condition(digest) WHERE state='open';
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY, tick INTEGER NOT NULL, action TEXT NOT NULL, actor TEXT NOT NULL,
  subject TEXT NOT NULL, detail TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS audit_by_subject ON audit(subject,id);
CREATE TABLE IF NOT EXISTS handoff (
  id TEXT PRIMARY KEY,
  export TEXT NOT NULL REFERENCES export(id),
  actor TEXT NOT NULL REFERENCES staff(name),
  directory_device TEXT NOT NULL,
  directory_inode TEXT NOT NULL,
  requested INTEGER NOT NULL,
  completed INTEGER,
  digest TEXT,
  CHECK((completed IS NULL)=(digest IS NULL))
) STRICT;
CREATE INDEX IF NOT EXISTS handoff_by_export ON handoff(export,id);

CREATE TABLE IF NOT EXISTS tray (
  id TEXT PRIMARY KEY,
  item TEXT NOT NULL REFERENCES item(code),
  parent INTEGER NOT NULL,
  actor TEXT NOT NULL REFERENCES staff(name),
  fingerprint TEXT NOT NULL,
  spec TEXT NOT NULL,
  queued_at INTEGER NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('queued','admitted','cancelled')),
  settled_at INTEGER,
  revision INTEGER,
  FOREIGN KEY(item,revision) REFERENCES revision(item,number)
) STRICT;
CREATE INDEX IF NOT EXISTS tray_by_item ON tray(item,state,id);
CREATE TABLE IF NOT EXISTS scrub (
  id TEXT PRIMARY KEY, item TEXT, actor TEXT NOT NULL REFERENCES staff(name), created INTEGER NOT NULL,
  completed INTEGER, capture_through TEXT
) STRICT;
CREATE TABLE IF NOT EXISTS scrub_member (
  run TEXT NOT NULL REFERENCES scrub(id), digest TEXT NOT NULL REFERENCES blob(digest),
  length INTEGER NOT NULL, verdict TEXT CHECK(verdict IN ('verified','unhealthy','held')),
  inspected INTEGER, condition INTEGER REFERENCES condition(id), PRIMARY KEY(run,digest)
) STRICT;

-- 跨馆交接：预先核实的指定接收方身份凭据（Ed25519 公钥）
CREATE TABLE IF NOT EXISTS relay_receiver (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  credential_id TEXT NOT NULL UNIQUE,
  public_key TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
  registered_at INTEGER NOT NULL,
  registered_by TEXT NOT NULL REFERENCES staff(name),
  note TEXT NOT NULL DEFAULT ''
) STRICT;

-- 一次交接 engagement：编号与本地移交尝试 handoff.id 相同，绑定出口、接收方、用途与目录
CREATE TABLE IF NOT EXISTS relay_handover (
  id TEXT PRIMARY KEY,
  export TEXT NOT NULL REFERENCES export(id),
  handoff_id TEXT NOT NULL UNIQUE REFERENCES handoff(id),
  receiver TEXT NOT NULL REFERENCES relay_receiver(id),
  purpose TEXT NOT NULL,
  directory_device TEXT NOT NULL,
  directory_inode TEXT NOT NULL,
  file_name TEXT NOT NULL,
  file_digest TEXT NOT NULL,
  file_length INTEGER NOT NULL,
  manifest TEXT NOT NULL,
  offer_doc TEXT NOT NULL,
  offer_hash TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('offered','local_delivered','received','withdrawing','pending_check','withdrawn')),
  ordering TEXT NOT NULL DEFAULT 'none' CHECK(ordering IN ('none','active','before_withdrawal_proven','after_withdrawal','awaiting_order_evidence','withdrawal_acknowledged')),
  opened_by TEXT NOT NULL REFERENCES staff(name),
  opened_at INTEGER NOT NULL,
  withdraw_at INTEGER,
  withdraw_reason TEXT,
  withdraw_seq INTEGER,
  withdraw_doc TEXT,
  withdraw_hash TEXT,
  withdraw_ack_id TEXT,
  withdraw_reached_at INTEGER,
  receipt_id TEXT,
  receipt_hash TEXT,
  receipt_seen_at INTEGER,
  updated_at INTEGER NOT NULL,
  CHECK((withdraw_at IS NULL) = (withdraw_seq IS NULL))
) STRICT;
CREATE INDEX IF NOT EXISTS relay_handover_by_export ON relay_handover(export,id);
CREATE INDEX IF NOT EXISTS relay_handover_by_receiver ON relay_handover(receiver,id);

-- 两边实际交换过的全部可核实文书；被拒绝的材料也原样留存备查
CREATE TABLE IF NOT EXISTS relay_document (
  id INTEGER PRIMARY KEY,
  handover TEXT REFERENCES relay_handover(id),
  direction TEXT NOT NULL CHECK(direction IN ('outbound','inbound')),
  kind TEXT NOT NULL CHECK(kind IN ('offer','withdraw','receipt','withdraw-ack','unknown')),
  doc_id TEXT NOT NULL,
  seq INTEGER,
  file_name TEXT NOT NULL,
  doc_hash TEXT NOT NULL,
  raw TEXT NOT NULL,
  signer_credential TEXT,
  signer_public TEXT,
  signature_valid INTEGER NOT NULL DEFAULT 0 CHECK(signature_valid IN (0,1)),
  binding_ok INTEGER NOT NULL DEFAULT 0 CHECK(binding_ok IN (0,1)),
  verdict TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '{}',
  ingested_at INTEGER NOT NULL,
  UNIQUE(direction,kind,doc_id),
  UNIQUE(file_name,doc_hash)
) STRICT;
CREATE INDEX IF NOT EXISTS relay_document_by_handover ON relay_document(handover,id);
CREATE INDEX IF NOT EXISTS relay_document_by_kind ON relay_document(kind,verdict);
