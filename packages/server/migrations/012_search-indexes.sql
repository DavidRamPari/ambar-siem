-- Migration 012: what a search looks things up in (S20, docs/ARCHITECTURE.md §8.7).
--
-- events_words holds the words of everything an event says: its line, its host, user and
-- address, what kind of event it is and the value of each field. events_fields holds each
-- stored field with its value. Between them they find what the search language asks for, and
-- they take the place of the index that only had the words of the line.
--
-- Building them reads every stored event once, about a minute and a half per million.

-- Up Migration

-- The words of an event, for the index and for whoever asks it. A search has to be able to
-- count on every word of a value being here, so letters and digits are the only thing that
-- stays together: the parser of PostgreSQL would keep web-01, /a/b.php, 10.0.0.1 and a@b.c in
-- one piece, and would leave out <tags>.
CREATE FUNCTION event_words(source text, host text, category text, action text, outcome text,
                            user_name text, src_ip inet, src_port integer, message text,
                            fields jsonb)
RETURNS tsvector LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE COST 2000 AS $$
DECLARE
  said text;
BEGIN
  -- The long values of a web log are in its line as they are, so they are not read twice,
  -- unless the line was cut (at 8,192 characters) and does not hold them all.
  said := jsonb_path_query_array(
    CASE WHEN source IN ('nginx_access', 'apache_access') AND octet_length(message) < 8192
      THEN fields - '{cs-user-agent,cs-referer,cs-uri-stem,cs-uri-query,url.original}'::text[]
      ELSE fields END, '$.*')::text;
  IF position('\' IN said) > 0 THEN
    -- Written as JSON, a line break is \n: its letter is not part of the next word.
    said := regexp_replace(said, '\\(?:["\\/bfnrt]|u[0-9a-f]{4})', ' ', 'g');
  END IF;
  said := concat_ws(' ', message, host, user_name, host(src_ip), src_port, source, category,
                    action, outcome, said);
  said := replace(replace(replace(replace(replace(replace(replace(
          replace(replace(replace(replace(replace(replace(replace(said,
            '/', ' '), '.', ' '), '-', ' '), '_', ' '), '@', ' '), ':', ' '), '<', ' '),
            '&', ' '), '+', ' '), '~', ' '), '#', ' '), '%', ' '), '?', ' '), '=', ' ');
  IF octet_length(said) > 2046 THEN
    -- PostgreSQL leaves out a word of more than 2,046 bytes. In pieces, its beginning is found.
    said := regexp_replace(said, '([[:alnum:]]{200})(?=[[:alnum:]])', '\1 ', 'g');
  END IF;
  RETURN to_tsvector('pg_catalog.simple', said);
END
$$;

DROP INDEX events_message_fts;
CREATE INDEX events_words ON events USING gin (
  event_words(source, host, category, action, outcome, user_name, src_ip, src_port, message,
              fields));
CREATE INDEX events_fields ON events USING gin (fields jsonb_path_ops);
ANALYZE events;

-- Down Migration

DROP INDEX events_words, events_fields;
DROP FUNCTION event_words(text, text, text, text, text, text, inet, integer, text, jsonb);
CREATE INDEX events_message_fts ON events USING gin (to_tsvector('simple', message));
