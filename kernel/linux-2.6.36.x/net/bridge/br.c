/*
 *	Generic parts
 *	Linux ethernet bridge
 *
 *	Authors:
 *	Lennert Buytenhek		<buytenh@gnu.org>
 *
 *	This program is free software; you can redistribute it and/or
 *	modify it under the terms of the GNU General Public License
 *	as published by the Free Software Foundation; either version
 *	2 of the License, or (at your option) any later version.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/netdevice.h>
#include <linux/etherdevice.h>
#include <linux/init.h>
#include <linux/llc.h>
#include <net/llc.h>
#include <net/stp.h>

#include "br_private.h"

// +++ Gemtek
// Gemtek +++ 20111212 --- for blocking Buffalo Airstation tool for "Access" page
#include	"GTK_Specific_Ctrl_For_Bridge.h"
// --- Gemtek

// Gemtek gemtek_simple_login +++
#include "gemtek_simple_login.h"
extern unsigned char accept_mac[MAX_LOG_MAC][6];
extern unsigned char log_mac[MAX_LOG_MAC][6];
extern unsigned char lan_mac[6];
extern unsigned int log_timer[MAX_LOG_MAC];
extern unsigned long lan_ip_add;
extern unsigned int check_mssid_mode;
extern struct timer_list Timeout;
extern char *log_message;
extern char *log_admin_message;
// --- Gemtek

int (*br_should_route_hook)(struct sk_buff *skb);

static const struct stp_proto br_stp_proto = {
	.rcv	= br_stp_rcv,
};

static struct pernet_operations br_net_ops = {
	.exit	= br_net_exit,
};

static int __init br_init(void)
{
	int err;

	err = stp_proto_register(&br_stp_proto);
	if (err < 0) {
		pr_err("bridge: can't register sap for STP\n");
		return err;
	}

	err = br_fdb_init();
	if (err)
		goto err_out;

	err = register_pernet_subsys(&br_net_ops);
	if (err)
		goto err_out1;

	err = br_netfilter_init();
	if (err)
		goto err_out2;

// +++ Gemtek
#ifdef		_GTK_Specific_Ctrl_For_Bridge_
	Init_Lan_Wlan_Access_Ctrl ();
	Init_Br_Isolation_MAC();
#endif		/* end of _GTK_Specific_Ctrl_For_Bridge_ */
// --- Gemtek

// Gemtek gemtek_simple_login +++
	log_message = kmalloc(10240, GFP_USER);
	memset(log_message, 0, 10240);
	if(!log_message)
		printk(KERN_EMERG "create log message string buffer fail\n");
	log_admin_message = kmalloc(10240, GFP_USER);
	memset(log_admin_message, 0, 10240);
	if(!log_admin_message)
		printk(KERN_EMERG "create log message string buffer fail\n");			
	if(br_create_proc_read_write_entry("ADD_MAC",0,NULL,NULL,PROC_ADD_MAC_proc,NULL))
		DEBUGP("create_proc_read_write_entry: fail\n");
	else
		DEBUGP("create_proc_read_write_entry : success\n");			

	if(br_create_proc_read_write_entry("CHECK_MSSID_MODE",0,NULL,NULL,PROC_CHECK_MSSID_MODE_proc,NULL))
		printk(KERN_EMERG "create_proc_read_write_entry: fail\n");
	else
		printk(KERN_EMERG "create_proc_read_write_entry : success\n");			


	if(br_create_proc_read_write_entry("DEL_MAC",0,NULL,NULL,PROC_DEL_MAC_proc,NULL))
		DEBUGP("create_proc_read_write_entry: fail\n");
	else
		DEBUGP("create_proc_read_write_entry : success\n");			

	if(br_create_proc_read_write_entry("SHOW_MAC",0,NULL,PROC_SHOW_MAC_proc,NULL,NULL))
		DEBUGP("create_proc_read_write_entry: fail\n");
	else
		DEBUGP("create_proc_read_write_entry : success\n");			

	if(br_create_proc_read_write_entry("SHOW_LOG_MAC",0,NULL,PROC_SHOW_LOG_MAC_proc,NULL,NULL))
		DEBUGP("create_proc_read_write_entry: fail\n");
	else
		DEBUGP("create_proc_read_write_entry : success\n");			


	if(br_create_proc_read_write_entry("ADD_LAN_MAC",0,NULL,NULL,PROC_ADD_LAN_MAC_proc,NULL))
		DEBUGP("create_proc_read_write_entry: fail\n");
	else
		DEBUGP("create_proc_read_write_entry : success\n");		

	if(br_create_proc_read_write_entry("ADD_DISCONN_MAC",0,NULL,NULL,PROC_ADD_DISCONN_MAC_proc,NULL))
		DEBUGP("create_proc_read_write_entry: fail\n");
	else
		DEBUGP("create_proc_read_write_entry : success\n");		
	
	if(br_create_proc_read_write_entry("ADD_LAN_IP",0,NULL,NULL,PROC_ADD_LAN_IP_proc,NULL))
		DEBUGP("create_proc_read_write_entry: fail\n");
	else
		DEBUGP("create_proc_read_write_entry : success\n");		

	if(br_create_proc_read_write_entry("LOG_SHOW",0,NULL,PROC_LOG_SHOW_proc,NULL,NULL))
		DEBUGP("create_proc_read_write_entry: fail\n");
	else
		DEBUGP("create_proc_read_write_entry : success\n");	

	if(br_create_proc_read_write_entry("access_time",0,NULL,PROC_access_time_proc,NULL,NULL))
		DEBUGP("create_proc_read_write_entry: fail\n");
	else
		DEBUGP("create_proc_read_write_entry : success\n");
		
	if(br_create_proc_read_write_entry("log_admin",0,NULL,PROC_log_admin_proc,NULL,NULL))
		DEBUGP("create_proc_read_write_entry: fail\n");
	else
		DEBUGP("create_proc_read_write_entry : success\n");
	

	
// Gemtek gemtek_simple_login ---

	init_timer(&Timeout);
	Timeout.expires = jiffies + HZ;
	Timeout.function = TimeoutCheck;
	add_timer(&Timeout);

	err = register_netdevice_notifier(&br_device_notifier);
	if (err)
		goto err_out3;

	err = br_netlink_init();
	if (err)
		goto err_out4;

	brioctl_set(br_ioctl_deviceless_stub);

#if defined(CONFIG_ATM_LANE) || defined(CONFIG_ATM_LANE_MODULE)
	br_fdb_test_addr_hook = br_fdb_test_addr;
#endif

	return 0;
err_out4:
	unregister_netdevice_notifier(&br_device_notifier);
err_out3:
	br_netfilter_fini();
err_out2:
	unregister_pernet_subsys(&br_net_ops);
err_out1:
	br_fdb_fini();
err_out:
	stp_proto_unregister(&br_stp_proto);
	return err;
}

static void __exit br_deinit(void)
{
	stp_proto_unregister(&br_stp_proto);

	br_netlink_fini();
	unregister_netdevice_notifier(&br_device_notifier);
	brioctl_set(NULL);

	unregister_pernet_subsys(&br_net_ops);

	rcu_barrier(); /* Wait for completion of call_rcu()'s */

	br_netfilter_fini();
#if defined(CONFIG_ATM_LANE) || defined(CONFIG_ATM_LANE_MODULE)
	br_fdb_test_addr_hook = NULL;
#endif

	br_fdb_fini();
}

EXPORT_SYMBOL(br_should_route_hook);

module_init(br_init)
module_exit(br_deinit)
MODULE_LICENSE("GPL");
MODULE_VERSION(BR_VERSION);
