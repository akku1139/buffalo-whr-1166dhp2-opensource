# Recursively build the directories below
# 33ef80f (HEAD, tag: MATRIXSSL-3-7-2-OPEN, tag: MATRIXSSL-3-7-2-COMM, origin/master, origin/HEAD, master)

BUILD_ROOTFS_DIR = ../../romfs/

all: 
	make -C ./core all
	make -C ./matrixssl all
	make -C ./crypto all
	
clean: 
	make -C ./core clean
	make -C ./matrixssl clean
	make -C ./crypto clean
	
romfs:
	cp -af ./core/libcore_s.so $(BUILD_ROOTFS_DIR)lib
	cp -af ./crypto/libcrypt_s.so $(BUILD_ROOTFS_DIR)lib
	cp -af ./matrixssl/libssl_s.so $(BUILD_ROOTFS_DIR)lib
	cp -af ./certificate-Gemtek/privkeySrv.pem $(BUILD_ROOTFS_DIR)etc/privkeySrv.pem
	cp -af ./certificate-Gemtek/certSrv.pem $(BUILD_ROOTFS_DIR)etc/certSrv.pem
