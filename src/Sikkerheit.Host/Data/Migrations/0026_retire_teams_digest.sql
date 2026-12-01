-- The daily Teams digest is gone and no handler exists for its job type: a queued or retrying row would fail ten times
-- with an error alert each. The table of sent marks stays unused for now, so that the previous image can still run.
delete from job where type = 'teams_digest';
