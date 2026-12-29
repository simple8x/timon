/** Durable protected mission identity, intentionally free of provider and
 * launch dependencies so database bootstrap cannot create an import cycle. */
export const AIOS_FENCED_PREFIX = 'aios-fenced-';
/** First insertion and rename protection are in the same SQLite statement as
 * the mission row. A daemon reboot or deletion cannot turn a protected
 * mission into an ordinary one. */
export const AIOS_FENCED_MISSION_SQL = `
CREATE TABLE IF NOT EXISTS aios_fenced_missions (
  id TEXT PRIMARY KEY, agent_name TEXT NOT NULL
);
INSERT OR IGNORE INTO aios_fenced_missions
  SELECT id, agent_name FROM missions WHERE lower(substr(agent_name,1,12))='aios-fenced-';
CREATE TRIGGER IF NOT EXISTS aios_fenced_mission_reuse BEFORE INSERT ON missions
  WHEN EXISTS(SELECT 1 FROM aios_fenced_missions WHERE id=NEW.id)
  BEGIN SELECT RAISE(ABORT,'protected AIOS mission identity cannot be reused'); END;
CREATE TRIGGER IF NOT EXISTS aios_fenced_mission_insert AFTER INSERT ON missions
  WHEN lower(substr(NEW.agent_name,1,12))='aios-fenced-'
  BEGIN INSERT INTO aios_fenced_missions VALUES(NEW.id,NEW.agent_name); END;
CREATE TRIGGER IF NOT EXISTS aios_fenced_mission_rebind BEFORE UPDATE OF id,agent_name ON missions
  WHEN (NEW.id<>OLD.id OR NEW.agent_name<>OLD.agent_name)
    AND (EXISTS(SELECT 1 FROM aios_fenced_missions WHERE id=OLD.id OR id=NEW.id)
      OR lower(substr(NEW.agent_name,1,12))='aios-fenced-')
  BEGIN SELECT RAISE(ABORT,'protected AIOS mission cannot be rebound'); END;
CREATE TRIGGER IF NOT EXISTS aios_fenced_marker_update BEFORE UPDATE ON aios_fenced_missions
  BEGIN SELECT RAISE(ABORT,'protected AIOS marker is immutable'); END;
CREATE TRIGGER IF NOT EXISTS aios_fenced_marker_delete BEFORE DELETE ON aios_fenced_missions
  BEGIN SELECT RAISE(ABORT,'protected AIOS marker is immutable'); END;
`;
export function requireAiosMissionBinding(agent: string, marker: string | undefined): void {
  const protectedName=agent.toLowerCase().startsWith(AIOS_FENCED_PREFIX);
  if ((marker !== undefined || protectedName) && marker !== agent)
    throw new Error('AIOS protected mission binding missing or changed');
}
