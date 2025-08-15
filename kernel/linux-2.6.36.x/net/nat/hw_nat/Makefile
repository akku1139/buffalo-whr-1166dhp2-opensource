obj-$(CONFIG_RA_HW_NAT) += hw_nat_1.o
hw_nat_1-objs := ra_nat.o foe_fdb.o util.o hwnat_ioctl.o

ifeq ($(CONFIG_RALINK_RT3052),y)
hw_nat_1-objs += sys_rfrw.o
endif

ifneq ($(CONFIG_HNAT_V2),y)
hw_nat_1-objs += acl_policy.o acl_ioctl.o
hw_nat_1-objs += ac_policy.o ac_ioctl.o
hw_nat_1-objs += mtr_policy.o mtr_ioctl.o
endif

