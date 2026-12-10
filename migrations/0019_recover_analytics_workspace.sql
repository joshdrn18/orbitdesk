-- Recover historical events only when the original resource and owner still match.
UPDATE analytics_events AS e SET workspace_id = COALESCE(
 (SELECT p.workspace_id FROM pages p WHERE e.resource_type='page' AND p.id=e.resource_id AND p.user_id=e.user_id),
 (SELECT b.workspace_id FROM bio_profiles b WHERE e.resource_type='bio_profile' AND b.id=e.resource_id AND b.user_id=e.user_id),
 (SELECT b.workspace_id FROM bio_links l JOIN bio_profiles b ON b.id=l.profile_id WHERE e.resource_type='bio_link' AND l.id=e.resource_id AND b.user_id=e.user_id)
) WHERE e.workspace_id IS NULL;
