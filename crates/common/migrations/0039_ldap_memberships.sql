-- Preserve SQLite lower() semantics: ASCII folds, all other code points match exactly.
-- Keep distinct group labels, including case and punctuation.
CREATE INDEX idx_user_groups_fold_group ON user_groups(lower(username), group_name);
