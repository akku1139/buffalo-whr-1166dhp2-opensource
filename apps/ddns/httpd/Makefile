#
# milli_httpd Makefile
#
# Copyright (C) 2001 Broadcom Corporation
#
# $Id: Makefile,v 1.7 2002/06/07 01:15:46 mhuang Exp $
#

CFLAGS	+= -I. -I$(TOP)/shared -I$(SRCBASE)/include -Wall
#CFLAGS	+= -g -DDEBUG
CFLAGS	+= -s -O2
LDFLAGS	+= -L$(TOP)/nvram

vpath %.c $(TOP)/shared

all: httpd

clean:
	rm -f *.o *~ httpd

install: all
	install -d $(INSTALLDIR)/usr/sbin
	install httpd $(INSTALLDIR)/usr/sbin
	$(STRIP) $(INSTALLDIR)/usr/sbin/httpd

httpd: wl.o cgi_motorola.o httpd_motorola.o cgi_802_11i.o cgi_apply.o cgi_apply_page.o cgi_common.o cgi_ej_function.o cgi_header.o cgi_init.o  cgi_post_cgi.o cgi_validate.o httpd.o ej.o cgi.o shutils.o $(TOP)/rc/interface.o
	$(CC) -o $@ $^ $(LDFLAGS) -lnvram
