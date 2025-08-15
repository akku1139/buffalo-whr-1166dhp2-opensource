/*
 * Structures created by the webcomp.exe tool 
 *	which support romable web pages
 *
 * Copyright (C) 2001 Broadcom Corporation
 *
 * $Id: wsIntrn.h,v 1.1 2002/03/12 18:57:48 davidm Exp $
 */

#define T(x)  x

typedef struct websRomPageIndex {
    char *fname;
    unsigned char *contents;
    int len;
} websRomPageIndexType;
