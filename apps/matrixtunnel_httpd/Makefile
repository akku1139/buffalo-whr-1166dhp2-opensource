#
# Matrixtunnel control scripts Makefile
#
# $Id: Makefile,v 1.1.1.1 2004/04/28 07:18:25 tom Exp $
#

CFLAGS	+= -s -O2 -Wall

CFLAGS	+= -I../nvram
#CFLAGS	+= $(PATHUSER)
#CFLAGS  += $(PATHGEM)
CFLAGS  += -I../matrixssl-3-7-2-open  -DLINUX
#LDFLAGS	+= $(LIBNVRAM) -L../httpd_LINKSYS_WRTR124GN/matrixssl/src -lmatrixsslstatic
LDFLAGS	+= -L../nvram -lnvram -L../matrixssl-3-7-2-open/matrixssl -lssl_s -L../matrixssl-3-7-2-open/core -lcore_s -L../matrixssl-3-7-2-open/crypto -lcrypt_s

OBJS		+= matrixtunnel.c  sslSocket.c
BUILD_ROOTFS_DIR = ../../romfs/

all: matrixtunnel_httpd

clean:
	rm -f *.o *~ matrixtunnel_httpd

install: all
	install -d $(INSTALLDIR)/bin
	install matrixtunnel_httpd $(INSTALLDIR)/bin
	
matrixtunnel_httpd: $(OBJS) 
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS) 
	$(STRIP) matrixtunnel_httpd

#$(OBJS): %.o: %.c Makefile
#	 $(CC) $(CFLAGS) -c $< -o $@

romfs:
	cp -af matrixtunnel_httpd $(BUILD_ROOTFS_DIR)bin
