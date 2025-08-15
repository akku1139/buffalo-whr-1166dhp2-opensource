#
#	Makefile for MatrixSSL static library
#	'make' builds debug (Default).
#	'make gold' builds optimized.
#
#	Copyright (c) 2013-2015 INSIDE Secure Corporation. All Rights Reserved.
#

MATRIXSSL_ROOT:=..
SRC:=\
	prf.c \
	sslv3.c \
	tls.c \
	dtls.c \
	psk.c \
	cipherSuite.c \
	hsHash.c \
	matrixssl.c \
	matrixsslApi.c \
	sslDecode.c \
	sslEncode.c





include $(MATRIXSSL_ROOT)/common.mk

# Generated files
LIBRARY:=libssl_s.so
STATIC:=libssl_s.a

all: compile

#compile: $(OBJS) $(STATIC)
compile: $(LIBRARY)
# Additional Dependencies
$(OBJS): $(MATRIXSSL_ROOT)/common.mk Makefile *.h

# Build the static library
# Redirect stderr to null so we don't see the 'empty file' warnings
$(STATIC): $(OBJS)
	$(AR) -rcuv $@ $^ 2>/dev/null

$(LIBRARY): $(OBJS)
	$(CC) -shared $^ -o $@
	
clean:
	rm -f $(LIBRARY) $(OBJS)

