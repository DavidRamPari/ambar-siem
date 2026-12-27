-- Migration 040: the words of a long text in the time of a short one (S69, ARCHITECTURE §8.7).
--
-- `event_words` parted a long word every 200 letters, with an expression that takes a hundred
-- times longer on it than on short ones: an event with 130,000 letters together took a tenth of a
-- second to store. Whoever visits a website writes that in its log. Now only the first 200 letters
-- of a long word are kept, which is all that a search asks for, and the escapes of JSON are taken
-- out one kind at a time. The words of any other event are the same, so the index stays as it is.

-- Up Migration

CREATE OR REPLACE FUNCTION event_words(
  source text, host text, category text, action text, outcome text, user_name text, src_ip inet,
  src_port integer, message text, fields jsonb)
RETURNS tsvector LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE COST 2000 AS $$
DECLARE
  web boolean := source IN ('nginx_access', 'apache_access');
  said text;
  named text[];
BEGIN
  -- The long values of a web log are in its line as they are, so they are not read twice,
  -- unless the line was cut (at 8,192 characters) and does not hold them all.
  said := jsonb_path_query_array(
    CASE WHEN web AND octet_length(message) < 8192
      THEN fields - '{cs-user-agent,cs-referer,cs-uri-stem,cs-uri-query,url.original,
                      ~8,~7,~2,~3,~c4}'::text[]
      ELSE fields END, '$.*')::text;
  IF position('\' IN said) > 0 THEN
    -- Written as JSON, a line break is \n: its letter is not part of the next word. Once each \\
    -- is gone, every \ that is left begins an escape.
    said := replace(replace(replace(replace(replace(replace(replace(said,
              '\\', ' '), '\"', ' '), '\n', ' '), '\r', ' '), '\t', ' '), '\b', ' '), '\f', ' ');
    IF octet_length(said) <= 2046 THEN
      said := regexp_replace(said, '\\u[0-9a-f]{4}', ' ', 'g');
    ELSE
      -- An expression takes a microsecond for each one that it finds, and here there can be
      -- thousands.
      FOR code IN 1..31 LOOP
        EXIT WHEN position('\' IN said) = 0;
        said := replace(said, '\u' || lpad(to_hex(code), 4, '0'), ' ');
      END LOOP;
    END IF;
  END IF;
  said := concat_ws(' ', message, host, user_name, host(src_ip), src_port, source, category,
                    action, outcome, said);
  said := replace(replace(replace(replace(replace(replace(replace(
          replace(replace(replace(replace(replace(replace(replace(said,
            '/', ' '), '.', ' '), '-', ' '), '_', ' '), '@', ' '), ':', ' '), '<', ' '),
            '&', ' '), '+', ' '), '~', ' '), '#', ' '), '%', ' '), '?', ' '), '=', ' ');
  -- The values with no letter and no longer number, by the name of their field. Those of a web
  -- log are found by their words, and search-sql.ts knows these names.
  IF NOT web OR fields - '{process.name,cs-method,cs-uri-stem,cs-uri-query,cs-version,sc-status,
        sc-bytes,cs-referer,cs-user-agent,http.request.time,url.original,url.query_decoded,c-ip,
        source.ip,source.address,
        ~0,~1,~2,~3,~4,~5,~6,~7,~8,~9,~c4,~c5,~c0,~be,~bf}'::text[] <> '{}' THEN
    SELECT array_agg(f.key || '=' || f.value) INTO named FROM jsonb_each_text(fields) AS f
     WHERE length(f.value) <= 45 AND f.value !~ '[[:alpha:]]|[0-9]{4}'
       AND octet_length(f.key) <= 200;
  END IF;
  IF said !~ '[^ -~]' THEN
    -- Only ASCII: the words are what is left between its marks. The parser would take twice as
    -- long to say the same, but for 1e5abc, which it parts after the number.
    said := replace(replace(replace(replace(replace(replace(replace(replace(replace(
            replace(replace(replace(replace(replace(replace(replace(replace(replace(said,
              '"', ' '), '''', ' '), '(', ' '), ')', ' '), '[', ' '), ']', ' '), '{', ' '),
              '}', ' '), ',', ' '), ';', ' '), '>', ' '), '|', ' '), '\', ' '), '!', ' '),
              '*', ' '), '$', ' '), '^', ' '), '`', ' ');
    IF octet_length(said) > 2046 AND said ~ '[^ ]{201}' THEN
      -- PostgreSQL has no word of more than 2,046 bytes. Of a long one, how it begins is found.
      said := (SELECT string_agg(left(word, 200), ' ') FROM string_to_table(said, ' ') AS word);
    END IF;
    RETURN array_to_tsvector(array_remove(string_to_array(lower(said), ' '), '') || named);
  END IF;
  IF octet_length(said) > 2046 AND said ~ '[[:alnum:]]{201}' THEN
    said := (
      SELECT string_agg(
               CASE WHEN length(part) <= 200 THEN part
                    -- With a sign that is not of ASCII, which parts it in two words.
                    WHEN part ~ '[^[:alnum:]]'
                      THEN regexp_replace(part, '([[:alnum:]]{200})[[:alnum:]]+', '\1 ', 'g')
                    ELSE left(part, 200) END, ' ')
        FROM string_to_table(said, ' ') AS part);
  END IF;
  RETURN to_tsvector('pg_catalog.simple', said) || coalesce(array_to_tsvector(named), '');
END
$$;

-- Down Migration

CREATE OR REPLACE FUNCTION event_words(
  source text, host text, category text, action text, outcome text, user_name text, src_ip inet,
  src_port integer, message text, fields jsonb)
RETURNS tsvector LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE COST 2000 AS $$
DECLARE
  web boolean := source IN ('nginx_access', 'apache_access');
  said text;
  named text[];
BEGIN
  -- The long values of a web log are in its line as they are, so they are not read twice,
  -- unless the line was cut (at 8,192 characters) and does not hold them all.
  said := jsonb_path_query_array(
    CASE WHEN web AND octet_length(message) < 8192
      THEN fields - '{cs-user-agent,cs-referer,cs-uri-stem,cs-uri-query,url.original,
                      ~8,~7,~2,~3,~c4}'::text[]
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
  -- The values with no letter and no longer number, by the name of their field. Those of a web
  -- log are found by their words, and search-sql.ts knows these names.
  IF NOT web OR fields - '{process.name,cs-method,cs-uri-stem,cs-uri-query,cs-version,sc-status,
        sc-bytes,cs-referer,cs-user-agent,http.request.time,url.original,url.query_decoded,c-ip,
        source.ip,source.address,
        ~0,~1,~2,~3,~4,~5,~6,~7,~8,~9,~c4,~c5,~c0,~be,~bf}'::text[] <> '{}' THEN
    SELECT array_agg(f.key || '=' || f.value) INTO named FROM jsonb_each_text(fields) AS f
     WHERE length(f.value) <= 45 AND f.value !~ '[[:alpha:]]|[0-9]{4}'
       AND octet_length(f.key) <= 200;
  END IF;
  IF said !~ '[^ -~]' THEN
    -- Only ASCII: the words are what is left between its marks. The parser would take twice as
    -- long to say the same, but for 1e5abc, which it parts after the number.
    said := replace(replace(replace(replace(replace(replace(replace(replace(replace(
            replace(replace(replace(replace(replace(replace(replace(replace(replace(said,
              '"', ' '), '''', ' '), '(', ' '), ')', ' '), '[', ' '), ']', ' '), '{', ' '),
              '}', ' '), ',', ' '), ';', ' '), '>', ' '), '|', ' '), '\', ' '), '!', ' '),
              '*', ' '), '$', ' '), '^', ' '), '`', ' ');
    RETURN array_to_tsvector(array_remove(string_to_array(lower(said), ' '), '') || named);
  END IF;
  RETURN to_tsvector('pg_catalog.simple', said) || coalesce(array_to_tsvector(named), '');
END
$$;
