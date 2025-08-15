/*
 *	include headers are copied from ppporedrv.c
 *
 * */

#ifndef __KERNEL__
#define __KERNEL__
#endif
#include <linux/version.h>
#include <linux/config.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/init.h>
#include <linux/capability.h>
#include <linux/sched.h>
#include <linux/interrupt.h>

#include <linux/module.h>
#include <linux/types.h>
#include <linux/netdevice.h>
#include <linux/timer.h>
#include <linux/skbuff.h>
#include <linux/if.h>
#include <linux/irqflags.h>
#include <linux/spinlock.h>
#include <linux/fs.h>
// #include <linux/iobuf.h>
// #include <linux/major.h>
// #include <linux/blkdev.h>
// #include <linux/raw.h>
// #include <linux/capability.h>
// #include <linux/smp_lock.h>
// #include <asm/uaccess.h>
//
// #ifdef CONFIG_KERNELVERSION
// #include <linux/kmod.h>
// #include <linux/device.h>
// #else
// #include <linux/devfs_fs_kernel.h>
// #endif
//
#include "defines.h"
#include "ipv6passthru.h"

#define IPV6_PASSTHRU_DEV 		"ipv6passthru"
#define IPV6_PASSTHRU_MAJOR 	249

int ipv6_passthru_ioctl( 
						struct file *flip, 
						unsigned int command, 
						unsigned long arg);

struct file_operations ipv6_passthru_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = ipv6_passthru_ioctl,
};

extern struct net_device *wan_dev;
extern struct net_device *br_dev;
extern struct net_device *lan_dev;
extern struct net_device *wlan_dev0;
extern struct net_device *wlan_dev1;
extern struct net_device *wlan_dev2;
extern struct net_device *wlan_dev3;
extern struct net_device *wlan_dev4;

extern struct tasklet_struct ipv6_passthru_tasklet;
extern struct sk_buff_head ipv6_pkt_queue;
extern int ipv6_passthru_init;
extern int ipv6_passthru_enable;
/*
extern int ipv6_passthru_debug;
*/
//extern struct net_device *dev_get_by_name(const char *name);

int  ipv6_wan_br_dev_init(char *Br, char *Wan, char *Lan, char *Wlan);
void ipv6_passthru_xmit(unsigned long unused);

int ipv6_passthru_ioctl( 
						struct file *flip, 
						unsigned int command, 
						unsigned long arg)
{
	switch (command)
	{
		case IPV6_PASSTHRU_IOCTL_ENABLE:
			ipv6_passthru_enable = 1;
			printk("ipv6_passthru_enable\n");
			break;
			
		case IPV6_PASSTHRU_IOCTL_DISABLE:
			ipv6_passthru_enable = 0;
			printk("ipv6_passthru_disable\n");
			break;
/*
		case IPV6_PASSTHRU_DEBUG_ENABLE:	
			ipv6_passthru_debug=1;
			break;
		case IPV6_PASSTHRU_DEBUG_DISABLE:
			ipv6_passthru_debug=0;
			break;
*/
		default:
			break;
	}
	return 0;
}

void ipv6_passthru_xmit(unsigned long unused)
{

	struct sk_buff *skb;
	//struct net_device *dev;
	unsigned long flags;
	spinlock_t ipv6_lock = SPIN_LOCK_UNLOCKED;
	//int i;

	for (;;)
	{
		spin_lock_irqsave(&ipv6_lock, flags);
		skb = __skb_dequeue(&ipv6_pkt_queue);
		if (!skb)
			break;

		if ((ipv6_passthru_init == 0) || (ipv6_passthru_enable == 0))
		{
			kfree_skb(skb);
			spin_unlock_irqrestore(&ipv6_lock, flags);
			continue;
		}

		spin_unlock_irqrestore(&ipv6_lock, flags);

		if (skb->dev ==  wan_dev)
		{
			skb->dev = br_dev;
			skb_push(skb, ETH_HLEN);		
			br_dev->netdev_ops->ndo_start_xmit(skb, br_dev);
		} 		
		else
		{
			kfree_skb(skb);
		}
	}	
	spin_unlock_irqrestore(&ipv6_lock, flags);
}

int ipv6_wan_br_dev_init(char *Br, char *Wan, char *Lan, char *Wlan)
{	
	br_dev = dev_get_by_name(&init_net,Br);
	
	if (!br_dev)
	{
		return -1;
		printk("br_dev does not exist\n");
	}

	dev_put(br_dev);	/* for dev_get_by_name */
	
	wan_dev = dev_get_by_name(&init_net,Wan);

	if (!wan_dev)
	{
		return -1;
		printk("wan_dev does not exist\n");
	}

	dev_put(wan_dev); /*dev_get_by_name */

	lan_dev = dev_get_by_name(&init_net,Lan);

	if (!lan_dev)
	{
		return -1;
		printk("lan_dev does not exist\n");
	}

	dev_put(lan_dev);

        wlan_dev0 = dev_get_by_name(&init_net,Wlan);
	if(!wlan_dev0)
        {
                return -1;
                printk("wlan_dev0 does not exist\n");
        }
	dev_put(wlan_dev0);
#if 0		
        wlan_dev1 = dev_get_by_name(Wlan1);
	if(wlan_dev1)
	        dev_put(wlan_dev1);

        wlan_dev2 = dev_get_by_name(Wlan2);
	if(wlan_dev2)
	        dev_put(wlan_dev2);

        wlan_dev3 = dev_get_by_name(Wlan3);
	if(wlan_dev3)
	        dev_put(wlan_dev3);

        wlan_dev4 = dev_get_by_name(Wlan4);
	if(wlan_dev4)
	        dev_put(wlan_dev4);
#endif


	return 0;
	
}

static int __init ipv6passthru_init(void)
{
	int ret;

	ret = ipv6_wan_br_dev_init("br0", "vlan0002", "vlan0001", "ra0");
	if (ret < 0)
	{
		printk("ipv6_wan_br_dev_init failed\n");
		return -1;
	}
	
	ret = register_chrdev(IPV6_PASSTHRU_MAJOR, IPV6_PASSTHRU_DEV, &ipv6_passthru_fops);
	if (ret < 0)
	{
		printk("register_chrdev %s failed\n", IPV6_PASSTHRU_DEV);
		return -1;
	}

	skb_queue_head_init(&ipv6_pkt_queue);
	tasklet_init(&ipv6_passthru_tasklet, ipv6_passthru_xmit, 0);

	ipv6_passthru_init = 1;
	printk("ipv6 pass through init OK\n");
	return 0;
}


static void __exit ipv6passthru_exit(void)
{
	ipv6_passthru_enable = 0;
	ipv6_passthru_init = 0;
	tasklet_kill(&ipv6_passthru_tasklet);
	unregister_chrdev(IPV6_PASSTHRU_MAJOR, IPV6_PASSTHRU_DEV);
}


module_init(ipv6passthru_init);
module_exit(ipv6passthru_exit);
MODULE_LICENSE("GPL");

