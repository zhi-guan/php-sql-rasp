#ifndef RASP_TOKENIZER_H
#define RASP_TOKENIZER_H

#include <stddef.h>

#define RASP_TOK_SCRATCH_CAP 4096

typedef enum {
    RASP_DIALECT_AUTO = 0,     /* Unknown dialect: safe defaults + dual-pass on ambiguous constructs */
    RASP_DIALECT_MYSQL = 1,    /* MySQL: backslash escapes in '...'/"...", # comment, non-nested block comments, inline comments */
    RASP_DIALECT_PGSQL = 2,    /* PostgreSQL: standard_conforming_strings (only E'...' backslash), # operator, nested block comments */
    RASP_DIALECT_STANDARD = 3  /* Standard SQL (e.g. SQLite): no backslash escapes, # operator */
} rasp_dialect_t;

typedef enum {
    RASP_TOK_WORD = 1,          /* SQL keywords, identifiers, function names */
    RASP_TOK_STRING,            /* '...', "...", E'...', $$...$$, $tag$...$tag$ */
    RASP_TOK_UNCLOSED_STRING,   /* Unterminated quote */
    RASP_TOK_QUOTED_IDENT,      /* `identifier` (MySQL), "identifier" (PostgreSQL / standard SQL) */
    RASP_TOK_NUMBER,            /* 123, 3.14, 0x1a */
    RASP_TOK_SEMI,              /* ; */
    RASP_TOK_LPAREN,            /* ( */
    RASP_TOK_RPAREN,            /* ) */
    RASP_TOK_COMMA,             /* , */
    RASP_TOK_DOT,               /* . */
    RASP_TOK_OP,                /* =, !=, <>, <=, >=, ~, ::, #>, #>>, #-, +, -, *, /, etc. */
    RASP_TOK_COMMENT_LINE,      /* -- <ws>, #... */
    RASP_TOK_COMMENT_INLINE,    /* MySQL executable inline comment marker (slash-star-bang / closing star-slash) */
    RASP_TOK_COMMENT_BLOCK,     /* Normal closed block comment (slash-star ... star-slash) */
    RASP_TOK_COMMENT_UNCLOSED   /* Unterminated block comment (slash-star ... EOF) */
} rasp_tok_type_t;

typedef struct {
    rasp_tok_type_t type;
    size_t          start;
    size_t          len;
} rasp_token_t;

typedef struct {
    rasp_token_t *items;     /* Caller-owned fixed buffer: ZERO malloc/free */
    size_t        count;
    size_t        cap;
    int           truncated;
} rasp_token_list_t;

#define RASP_NO_VERSION_SKIP 0xffffffffu

typedef struct {
    const char    *sql;
    size_t         sql_len;
    size_t         pos;
    rasp_dialect_t dialect;
    int            in_inline_comment;    /* Inside an executable comment */

    /*
     * Which executable comments the server runs depends on its version, which is unknown here.
     * Set these after rasp_lexer_init() to lex the SQL as a server that ignores some of them.
     */
    unsigned int   skip_version_from;    /* Versioned comments >= this are plain comments */
    int            skip_mariadb;         /* MariaDB-only (slash-star-M-bang) comments are plain comments */

    /* Observations, valid for the part lexed so far */
    unsigned int   max_executed_version; /* Highest version among comments lexed as executable */
    int            has_mariadb_comment;
    int            pg_ambiguous;         /* Contains a construct PostgreSQL lexes differently from MySQL */
    int            has_backtick;
} rasp_lexer_t;

void rasp_token_list_attach(rasp_token_list_t *list, rasp_token_t *storage, size_t cap);

void rasp_lexer_init(rasp_lexer_t *lex, const char *sql, size_t sql_len, rasp_dialect_t dialect);

/*
 * Lex next token from lex into *out_tok.
 * Returns 1 if a token was produced, 0 at EOF.
 */
int rasp_lexer_next(rasp_lexer_t *lex, rasp_token_t *out_tok);

/*
 * Tokenize SQL string (MySQL & PostgreSQL dialects) into caller-provided fixed buffer.
 * Performs ZERO dynamic heap allocations.
 */
void rasp_tokenize_sql_dialect(const char *sql, size_t sql_len, rasp_dialect_t dialect, rasp_token_list_t *out);
void rasp_tokenize_sql(const char *sql, size_t sql_len, rasp_token_list_t *out);

/* Case-insensitive token text comparison helper */
int rasp_tok_equals_ci(const char *sql, const rasp_token_t *tok, const char *lit);

#endif /* RASP_TOKENIZER_H */
