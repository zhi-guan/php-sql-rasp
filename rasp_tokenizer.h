#ifndef RASP_TOKENIZER_H
#define RASP_TOKENIZER_H

#include <stddef.h>

#define RASP_TOK_SCRATCH_CAP 4096

typedef enum {
    RASP_TOK_WORD = 1,          /* SQL keywords, identifiers, function names */
    RASP_TOK_STRING,            /* '...', "...", $$...$$, $tag$...$tag$ */
    RASP_TOK_UNCLOSED_STRING,   /* Unterminated quote */
    RASP_TOK_BACKTICK,          /* MySQL `identifier` */
    RASP_TOK_NUMBER,            /* 123, 3.14, 0x1a */
    RASP_TOK_SEMI,              /* ; */
    RASP_TOK_LPAREN,            /* ( */
    RASP_TOK_RPAREN,            /* ) */
    RASP_TOK_COMMA,             /* , */
    RASP_TOK_DOT,               /* . */
    RASP_TOK_OP,                /* =, !=, <>, <=, >=, ~, ::, +, -, *, /, etc. */
    RASP_TOK_COMMENT_LINE,      /* -- <ws>, #... */
    RASP_TOK_COMMENT_INLINE,    /* MySQL executable inline comment (slash-star-bang) */
    RASP_TOK_COMMENT_BLOCK      /* Normal block comment (slash-star) */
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

void rasp_token_list_attach(rasp_token_list_t *list, rasp_token_t *storage, size_t cap);

/*
 * Tokenize SQL string (MySQL & PostgreSQL dialects) into caller-provided fixed buffer.
 * Performs ZERO dynamic heap allocations.
 */
void rasp_tokenize_sql(const char *sql, size_t sql_len, rasp_token_list_t *out);

/* Case-insensitive token text comparison helper */
int rasp_tok_equals_ci(const char *sql, const rasp_token_t *tok, const char *lit);

#endif /* RASP_TOKENIZER_H */
