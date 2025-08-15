# Philipp Benner		
# http://philippb.tk		

#INSTALL_EXEC := ../../../buildroot/build_mips_nofpu/root/usr/sbin

BIN = updatedd
#IDIR = $(INSTALLDIR)/sbin
#LDIR = $(INSTALLDIR)/lib
#XDIR = /lib
MARCH = `uname -m`

#LD=mips-linux-uclibc-ld
#CC=mips-linux-uclibc-gcc
#STRIP := mips-linux-uclibc-strip

BUILD_ROOTFS_DIR=../../romfs/

#LD = $(CC)
CF = -I. -Wall -pipe
CF += -I../nvram/ -I../gt_log/ -I../openssl-0.9.8e/include
#CL = -L$(LIBDIR) -ldl
LDFLAGS	+= -L. -L../nvram/ -lnvram -L../gt_utilities/ -lgtutils -lpthread -L../gt_log/ -lgtlog -L../openssl-0.9.8e -lssl -lcrypto

CF += -DCONFIG_NEW_DYNAMIC_DNS_BUFFALO

all:
	${CC} ${CF} -c src/updatedd.c src/modules/base64encode.c src/modules/get_connection.c src/modules/error.c src/modules/get_ifaddr.c src/modules/GetHostByName.c src/libs/dyndns.c src/libs/ovh.c src/libs/ods.c src/libs/hn.c src/libs/noip.c src/libs/tzo.c src/libs/changeip.c src/libs/bufddns.c
	${CC} ${CF} $(LDFLAGS) -o ${BIN} updatedd.o error.o base64encode.o get_connection.o get_ifaddr.o GetHostByName.o dyndns.o ovh.o ods.o hn.o noip.o tzo.o changeip.o bufddns.o


	rm -f *.o

debug:
	${LD} ${GFLAGS} -fPIC -c src/modules/base64encode.c src/modules/get_connection.c src/modules/error.c src/modules/get_ifaddr.c src/modules/GetHostByName.c src/libs/dyndns.c src/libs/ovh.c src/libs/ods.c src/libs/hn.c src/libs/noip.c src/libs/tzo.c src/libs/changeip.c
	rm -f *.o



clean:
	rm -f *.o
	rm -f ${BIN}

install:
#	cp ${BIN} ${IDIR}/${BIN}

romfs: 
	$(ROMFSINST) /usr/sbin/updatedd
	install ./client.cert $(BUILD_ROOTFS_DIR)usr/sbin/
	install ./client.priv $(BUILD_ROOTFS_DIR)usr/sbin/
	install ./server_buf.cert $(BUILD_ROOTFS_DIR)usr/sbin/
	install ./server_buf_2038.cert $(BUILD_ROOTFS_DIR)usr/sbin/

uninstall:
	rm -f ${IDIR}/${BIN}
