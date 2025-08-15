// Gemtek +++ 20111129 -- block airstation tool from WEP interface (ra1)
//	UDP broadcast port (from router) currently is 22359
#define		ASTOOL_2ndSSID_BLOCK
#define		_GTK_Specific_Ctrl_For_Bridge_
/*
 *	Forwarding decision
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

#include <linux/err.h>
#include <linux/slab.h>
#include <linux/kernel.h>
#include <linux/netdevice.h>
#include <linux/netpoll.h>
#include <linux/skbuff.h>
#include <linux/if_vlan.h>
#include <linux/netfilter_bridge.h>
#include <linux/ip.h>
#include "br_private.h"

static int deliver_clone(const struct net_bridge_port *prev,
			 struct sk_buff *skb,
			 void (*__packet_hook)(const struct net_bridge_port *p,
					       struct sk_buff *skb));

#ifdef		ASTOOL_2ndSSID_BLOCK
#include <linux/udp.h>
#endif
// +++ Gemtek
#ifdef		_GTK_Specific_Ctrl_For_Bridge_
extern int lan_wlan_ac_flag;
#endif		/* end of _GTK_Specific_Ctrl_For_Bridge_ */
// --- Gemtek
#define IPv6_PASSTHRU
extern struct net_device *wan_dev;
extern struct net_device *br_dev;
extern struct net_device  *lan_dev;
extern struct net_device *wlan_dev0;
extern struct net_device *wlan_dev1;
extern struct net_device *wlan_dev2;
extern struct net_device *wlan_dev3;
extern struct net_device *wlan_dev4;

extern struct tasklet_struct ipv6_passthru_tasklet;
extern struct sk_buff_head ipv6_pkt_queue;
extern int ipv6_passthru_init;
extern int ipv6_passthru_enable;

extern int is_br_mode;
extern unsigned char br_iso_mac[6];

#ifdef BLOCK_WLAN_FW
unsigned char wireless_connect_flag[4]={1,1,1,1};
unsigned char wireless_connect_flag_5g[4]={1,1,1,1};
// +++ Gemtek
unsigned char *wlan_access_ssid1;
unsigned char *wlan_access_ssid2;
unsigned char *wlan_access_ssid1_5g;
unsigned char *wlan_access_ssid2_5g;
// --- Gemtek
static inline int should_forward(const struct net_device *in_device,const struct net_device *out_device,struct sk_buff *skb)
{
	int in_holder = 1;
	int out_holder = 1;
	unsigned short proto = 0x0000;
	unsigned char *check_mac;
	//struct iphdr *ip;
/*
	// ra3 for AOSS, Do not care.
        if( !wireless_connect_flag[0] && ( (!strcmp(in_device->name,"ra0")&&strcmp(out_device->name,"vlan0002")) || (!strcmp(out_device->name,"ra0")&&strcmp(in_device->name,"vlan0002")) ) )
                return 0;
        else if( !wireless_connect_flag[1] && ( (!strcmp(in_device->name,"ra1")&&strcmp(out_device->name,"vlan0002")) || (!strcmp(out_device->name,"ra1")&&strcmp(in_device->name,"vlan0002")) ) )
                return 0;
#if 0
        else if( !wireless_connect_flag[2] && (!strcmp(in_device->name,"ra2") || !strcmp(out_device->name,"ra2")) )
                return 0;
        else if( !wireless_connect_flag[3] && (!strcmp(in_device->name,"ra4") || !strcmp(out_device->name,"ra4")) )
								return 0;
#endif								
#ifdef A_BAND
        else if( !wireless_connect_flag_5g[0] && ( (!strcmp(in_device->name,"rai0")&&strcmp(out_device->name,"vlan0002")) || (!strcmp(out_device->name,"rai0")&&strcmp(in_device->name,"vlan0002")) ) )
                return 0;
        else if( !wireless_connect_flag_5g[1] && ( (!strcmp(in_device->name,"rai1")&&strcmp(out_device->name,"vlan0002")) || (!strcmp(out_device->name,"rai1")&&strcmp(in_device->name,"vlan0002")) ) )
                return 0;
        else if( !wireless_connect_flag[2] && !wireless_connect_flag_5g[2] && !strncmp(in_device->name,"ra",2) && !strncmp(out_device->name,"ra",2) )//privacy of 24G and 5G are all enabled. Do not forward packets between all wireless interface.
                return 0;
#if 0
        else if( !wireless_connect_flag_5g[2] && (!strcmp(in_device->name,"rai2") || !strcmp(out_device->name,"rai2")) )
                return 0;
        else if( !wireless_connect_flag_5g[3] && (!strcmp(in_device->name,"rai4") || !strcmp(out_device->name,"rai4")) )
								return 0;
#endif								
#endif					
*/
/*
	Bridge mode wireless separate feature:
		When bridge mode, isolated SSID can communicate with DHCP gateway device
		1. br_iso_mac: MAC address of DHCP gateway device (need to fill this in user space program)
		2. Need to allow DHCP discover and DHCP request packet (broadcast with source IP 0.0.0.0)
		3. Need to allow ARP
*/
	// +++ Gemtek
	wlan_access_ssid1 = wireless_connect_flag[0];
	wlan_access_ssid2 = wireless_connect_flag[1];
	wlan_access_ssid1_5g = wireless_connect_flag_5g[0];
	wlan_access_ssid2_5g = wireless_connect_flag_5g[1];
	// --- Gemtek
	// ra3 for AOSS, Do not care.
	if( !wireless_connect_flag[0] && ( (in_holder = strcmp(in_device->name,"ra0")) == 0 || (out_holder = strcmp(out_device->name,"ra0")) == 0 ) )
	{
		if (is_br_mode == 1)
		{
			if (in_holder == 0) // packet is sent from wireless interface to other interface
			{
				check_mac = eth_hdr(skb)->h_dest;
				proto = eth_hdr(skb)->h_proto;
				
				if (proto == 0x0008) // IPv4
				{
					// DHCP discover / request
					if (check_mac[0]==0xFF && 
						check_mac[1]==0xFF &&
						check_mac[2]==0xFF &&
						check_mac[3]==0xFF &&
						check_mac[4]==0xFF &&
						check_mac[5]==0xFF
					)
					{
						//ip = ip_hdr(skb);
						if (ip_hdr(skb)->saddr == 0) // 0.0.0.0
						{
							return 1;
						}
					
					}
				}
				else if (proto == 0x0608) // ARP
				{
					return 1;
				}
			}
			else // packet is sent from other interface to wireless interface
			{
				check_mac = eth_hdr(skb)->h_source;
			}
			if (check_mac[0]==br_iso_mac[0] && 
				check_mac[1]==br_iso_mac[1] &&
				check_mac[2]==br_iso_mac[2] &&
				check_mac[3]==br_iso_mac[3] &&
				check_mac[4]==br_iso_mac[4] &&
				check_mac[5]==br_iso_mac[5]
			)
			{
				return 1;
			}
		}
		return 0;
	}
	else if( !wireless_connect_flag[1] && ( (in_holder = strcmp(in_device->name,"ra1")) == 0 || (out_holder = strcmp(out_device->name,"ra1")) == 0 ) )
	{
		if (is_br_mode == 1)
		{
			if (in_holder == 0) // packet is sent from wireless interface to other interface
			{
				check_mac = eth_hdr(skb)->h_dest;
				proto = eth_hdr(skb)->h_proto;
				
				if (proto == 0x0008) // IPv4
				{
					// DHCP discover / request
					if (check_mac[0]==0xFF && 
						check_mac[1]==0xFF &&
						check_mac[2]==0xFF &&
						check_mac[3]==0xFF &&
						check_mac[4]==0xFF &&
						check_mac[5]==0xFF
					)
					{
						//ip = ip_hdr(skb);
						if (ip_hdr(skb)->saddr == 0) // 0.0.0.0
						{
							return 1;
						}
					
					}
				}
				else if (proto == 0x0608) // ARP
				{
					return 1;
				}
			}
			else // packet is sent from other interface to wireless interface
			{
				check_mac = eth_hdr(skb)->h_source;
			}
			if (check_mac[0]==br_iso_mac[0] && 
				check_mac[1]==br_iso_mac[1] &&
				check_mac[2]==br_iso_mac[2] &&
				check_mac[3]==br_iso_mac[3] &&
				check_mac[4]==br_iso_mac[4] &&
				check_mac[5]==br_iso_mac[5]
			)
			{
				return 1;
			}
		}
		return 0;
	}
#ifdef A_BAND
	if( !wireless_connect_flag_5g[0] && ( (in_holder = strcmp(in_device->name,"rai0")) == 0 || (out_holder = strcmp(out_device->name,"rai0")) == 0 ) )
	{
		if (is_br_mode == 1)
		{
			if (in_holder == 0) // packet is sent from wireless interface to other interface
			{
				check_mac = eth_hdr(skb)->h_dest;
				proto = eth_hdr(skb)->h_proto;
				
				if (proto == 0x0008) // IPv4
				{
					// DHCP discover / request
					if (check_mac[0]==0xFF && 
						check_mac[1]==0xFF &&
						check_mac[2]==0xFF &&
						check_mac[3]==0xFF &&
						check_mac[4]==0xFF &&
						check_mac[5]==0xFF
					)
					{
						//ip = ip_hdr(skb);
						if (ip_hdr(skb)->saddr == 0) // 0.0.0.0
						{
							return 1;
						}
					
					}
				}
				else if (proto == 0x0608) // ARP
				{
					return 1;
				}
			}
			else // packet is sent from other interface to wireless interface
			{
				check_mac = eth_hdr(skb)->h_source;
			}
			if (check_mac[0]==br_iso_mac[0] && 
				check_mac[1]==br_iso_mac[1] &&
				check_mac[2]==br_iso_mac[2] &&
				check_mac[3]==br_iso_mac[3] &&
				check_mac[4]==br_iso_mac[4] &&
				check_mac[5]==br_iso_mac[5]
			)
			{
				return 1;
			}
		}
		return 0;
	}
	else if( !wireless_connect_flag_5g[1] && ( (in_holder = strcmp(in_device->name,"rai1")) == 0 || (out_holder = strcmp(out_device->name,"rai1")) == 0 ) )
	{
		if (is_br_mode == 1)
		{
			if (in_holder == 0) // packet is sent from wireless interface to other interface
			{
				check_mac = eth_hdr(skb)->h_dest;
				proto = eth_hdr(skb)->h_proto;
				
				if (proto == 0x0008) // IPv4
				{
					// DHCP discover / request
					if (check_mac[0]==0xFF && 
						check_mac[1]==0xFF &&
						check_mac[2]==0xFF &&
						check_mac[3]==0xFF &&
						check_mac[4]==0xFF &&
						check_mac[5]==0xFF
					)
					{
						//ip = ip_hdr(skb);
						if (ip_hdr(skb)->saddr == 0) // 0.0.0.0
						{
							return 1;
						}
					
					}
				}
				else if (proto == 0x0608) // ARP
				{
					return 1;
				}
			}
			else // packet is sent from other interface to wireless interface
			{
				check_mac = eth_hdr(skb)->h_source;
			}
			if (check_mac[0]==br_iso_mac[0] && 
				check_mac[1]==br_iso_mac[1] &&
				check_mac[2]==br_iso_mac[2] &&
				check_mac[3]==br_iso_mac[3] &&
				check_mac[4]==br_iso_mac[4] &&
				check_mac[5]==br_iso_mac[5]
			)
			{
				return 1;
			}
		}
		return 0;
	}
	else if( !wireless_connect_flag[2] && !wireless_connect_flag_5g[2] && !strncmp(in_device->name,"ra",2) && !strncmp(out_device->name,"ra",2) )//privacy of 24G and 5G are all enabled. Do not forward packets between all wireless interface.
		return 0;							
	else if( !strncmp(in_device->name,"ra3",3) || !strncmp(in_device->name,"rai3",4) )//for dual band guest port feature, do not forward packets between ra3 & rai3
		return 0;							
#endif
				else
                return 1;
}
#endif

/* Don't forward packets to originating port or forwarding diasabled */
static inline int should_deliver(const struct net_bridge_port *p,
				 const struct sk_buff *skb)
{
	return (((p->flags & BR_HAIRPIN_MODE) || skb->dev != p->dev) &&
		p->state == BR_STATE_FORWARDING);
}

static inline unsigned packet_length(const struct sk_buff *skb)
{
	return skb->len - (skb->protocol == htons(ETH_P_8021Q) ? VLAN_HLEN : 0);
}

int br_dev_queue_push_xmit(struct sk_buff *skb)
{
	/* drop mtu oversized packets except gso */
	if (packet_length(skb) > skb->dev->mtu && !skb_is_gso(skb))
		kfree_skb(skb);
	else {
		/* ip_fragment doesn't copy the MAC header */
		if (nf_bridge_maybe_copy_header(skb))
			kfree_skb(skb);
		else {
			skb_push(skb, ETH_HLEN);
			dev_queue_xmit(skb);
		}
	}

	return 0;
}

int br_forward_finish(struct sk_buff *skb)
{
	return NF_HOOK(NFPROTO_BRIDGE, NF_BR_POST_ROUTING, skb, NULL, skb->dev,
		       br_dev_queue_push_xmit);

}

static void __br_deliver(const struct net_bridge_port *to, struct sk_buff *skb)
{
	skb->dev = to->dev;

	if (unlikely(netpoll_tx_running(to->dev))) {
		if (packet_length(skb) > skb->dev->mtu && !skb_is_gso(skb))
			kfree_skb(skb);
		else {
			skb_push(skb, ETH_HLEN);
			br_netpoll_send_skb(to, skb);
		}
		return;
	}

	NF_HOOK(NFPROTO_BRIDGE, NF_BR_LOCAL_OUT, skb, NULL, skb->dev,
		br_forward_finish);
}

static void __br_forward(const struct net_bridge_port *to, struct sk_buff *skb)
{
	struct net_device *indev;

	if (skb_warn_if_lro(skb)) {
		kfree_skb(skb);
		return;
	}

#ifdef BLOCK_WLAN_FW
	if( !should_forward(skb->dev, to->dev, skb) )
	{
		kfree_skb(skb);
		return;
	}
#endif

	indev = skb->dev;
	skb->dev = to->dev;
	skb_forward_csum(skb);

	NF_HOOK(NFPROTO_BRIDGE, NF_BR_FORWARD, skb, indev, skb->dev,
		br_forward_finish);
}

/* called with rcu_read_lock */
void br_deliver(const struct net_bridge_port *to, struct sk_buff *skb)
{
	if (should_deliver(to, skb)) {
		__br_deliver(to, skb);
		return;
	}

	kfree_skb(skb);
}

/* called with rcu_read_lock */
void br_forward(const struct net_bridge_port *to, struct sk_buff *skb, struct sk_buff *skb0)
{
	if (should_deliver(to, skb)) {
		if (skb0)
			deliver_clone(to, skb, __br_forward);
		else
			__br_forward(to, skb);
		return;
	}

	if (!skb0)
		kfree_skb(skb);
}

static int deliver_clone(const struct net_bridge_port *prev,
			 struct sk_buff *skb,
			 void (*__packet_hook)(const struct net_bridge_port *p,
					       struct sk_buff *skb))
{
	struct net_device *dev = BR_INPUT_SKB_CB(skb)->brdev;

	skb = skb_clone(skb, GFP_ATOMIC);
	if (!skb) {
		dev->stats.tx_dropped++;
		return -ENOMEM;
	}

	__packet_hook(prev, skb);
	return 0;
}

static struct net_bridge_port *maybe_deliver(
	struct net_bridge_port *prev, struct net_bridge_port *p,
	struct sk_buff *skb,
	void (*__packet_hook)(const struct net_bridge_port *p,
			      struct sk_buff *skb))
{
	int err;

	if (!should_deliver(p, skb))
		return prev;

	if (!prev)
		goto out;

	err = deliver_clone(prev, skb, __packet_hook);
	if (err)
		return ERR_PTR(err);

out:
	return p;
}

/* called under bridge lock */
static void br_flood(struct net_bridge *br, struct sk_buff *skb,
		     struct sk_buff *skb0,
		     void (*__packet_hook)(const struct net_bridge_port *p,
					   struct sk_buff *skb))
{
	struct net_bridge_port *p;
	struct net_bridge_port *prev;
	struct iphdr* iph = ip_hdr(skb);

	prev = NULL;

#if 1
	if (skb->protocol == htons(ETH_P_IPV6))
	{
		//printk("br_flood : skb->dev->name %s\n",skb->dev->name);
		if(skb->dev == lan_dev || !strncmp(skb->dev->name, "ra", 2))
		{
			/*2010 01 14 wlan and lan can passthrought to wan */
			if (ipv6_passthru_init && ipv6_passthru_enable)
			{
				struct sk_buff *ipv6_skb;
				if (ipv6_skb = skb_clone(skb, GFP_ATOMIC))
				{
					ipv6_skb->dev = wan_dev;
					skb_push(ipv6_skb, ETH_HLEN);
					wan_dev->netdev_ops->ndo_start_xmit(ipv6_skb, wan_dev);
				}	
			}
		}
	}
#endif

	list_for_each_entry_rcu(p, &br->port_list, list) {
		// +++ Gemtek
#ifdef		_GTK_Specific_Ctrl_For_Bridge_
			// +++ 2015/3/9 Gemtek-> SSID can not be found by AirStation Configuration Utility when isolation is enabled.
			if(!wireless_connect_flag[0] && !memcmp(p->dev->name, "ra0", strlen("ra0"))){
				struct udphdr _hdr, *uh;
				uh = skb_header_pointer(skb, 20, sizeof(_hdr), &_hdr);
				
				if ((uh != NULL) && (uh->source != NULL)){
					if ( ntohs(uh->source) == 22359 )
					if ( uh->source == 22359 ){
						continue;
					}
					if ( ntohs(uh->dest) == 22359 )
					if ( uh->dest == 22359 ){
						goto out;
					}
				}
			}
			else if(!wireless_connect_flag[1] && !memcmp(p->dev->name, "ra1", strlen("ra1"))){
				struct udphdr _hdr, *uh;
				uh = skb_header_pointer(skb, 20, sizeof(_hdr), &_hdr);
				
				if ((uh != NULL) && (uh->source != NULL)){
					if ( ntohs(uh->source) == 22359 )
					if ( uh->source == 22359 ){
						continue;
					}
					if ( ntohs(uh->dest) == 22359 )
					if ( uh->dest == 22359 ){
						goto out;
					}
				}
			}
			else if(!wireless_connect_flag_5g[0] && !memcmp(p->dev->name, "rai0", strlen("rai0"))){
				struct udphdr _hdr, *uh;
				uh = skb_header_pointer(skb, 20, sizeof(_hdr), &_hdr);
				
				if ((uh != NULL) && (uh->source != NULL)){
					if ( ntohs(uh->source) == 22359 )
					if ( uh->source == 22359 ){
						continue;
					}
					if ( ntohs(uh->dest) == 22359 )
					if ( uh->dest == 22359 ){
						goto out;
					}
				}
			}
			else if(!wireless_connect_flag_5g[1] && !memcmp(p->dev->name, "rai1", strlen("rai1"))){
				struct udphdr _hdr, *uh;
				uh = skb_header_pointer(skb, 20, sizeof(_hdr), &_hdr);
				
				if ((uh != NULL) && (uh->source != NULL)){
					if ( ntohs(uh->source) == 22359 )
					if ( uh->source == 22359 ){
						continue;
					}
					if ( ntohs(uh->dest) == 22359 )
					if ( uh->dest == 22359 ){
						goto out;
					}
				}
			}
			// --- Gemtek
			if (lan_wlan_ac_flag != 3) // block access from WLAN or LAN
			{
				if (lan_wlan_ac_flag == 2) // [lan][wlan]=> [1][0] , [0][1] , [0][0]
				{
					if ( !memcmp ( p->dev->name , "ra" , strlen ( "ra" ) ) )
					{
						//printk("p->dev->name=%s\n",p->dev->name);
						struct udphdr _hdr, *uh;
						uh = skb_header_pointer(skb, 20, sizeof(_hdr), &_hdr);
				
						if ((uh != NULL) && (uh->source != NULL))
						{
							//printk("UDP flood to ra1 detected: port=[%u]\n", uh->source);
							if ( ntohs(uh->source) == 22359 ) // 22359
							if ( uh->source == 22359 )
							{
								//printk("UDP flood to ra1 detected: port=[%u]\n", ntohs(uh->source));
								//printk("UDP flood [:22359] to raX detected\n");
								//return p;
								continue;
							}
							if ( ntohs(uh->dest) == 22359 )
							if ( uh->dest == 22359 )
							{				
								if (!memcmp ( skb->dev->name , "ra" , strlen ( "ra" ) ))
								{
									printk("Add WLan log:%pI4",&iph->saddr);
								}	
							}
						}
					}
				}
				else if (lan_wlan_ac_flag == 1)
				{
					if ( !memcmp ( p->dev->name , "vlan0001" , strlen ( "vlan0001" ) ) || !memcmp ( p->dev->name , "vlan0002" , strlen ( "vlan0002" ) ))
					{
						struct udphdr _hdr, *uh;
						uh = skb_header_pointer(skb, 20, sizeof(_hdr), &_hdr);
				
						if ((uh != NULL) && (uh->source != NULL))
						{
							//printk("UDP flood to ra1 detected: port=[%u]\n", uh->source);
							//if ( ntohs(uh->source) == 22359 ) // 22359
							if ( uh->source == 22359 )
							{
								//printk("UDP flood to ra1 detected: port=[%u]\n", ntohs(uh->source));
								//printk("UDP flood [:22359] to vlan0001 detected\n");
								//return prev;
								continue;
							}
							if ( uh->dest == 22359 )
							{				
								if (!memcmp ( skb->dev->name , "vlan0001" , strlen ( "vlan0001" ) ) || !memcmp ( skb->dev->name , "vlan0002" , strlen ( "vlan0002" ) ))
								{
									printk("Add Lan log:%pI4",&iph->saddr);
								}	
							}
						}
					}
				}
				else if (lan_wlan_ac_flag == 0)
				{
					if ( !memcmp ( p->dev->name , "ra" , strlen ( "ra" ) ) || !memcmp ( p->dev->name , "vlan0001" , strlen ( "vlan0001" ) ) || !memcmp ( p->dev->name , "vlan0002" , strlen ( "vlan0002" ) ))
					{
						struct udphdr _hdr, *uh;
						uh = skb_header_pointer(skb, 20, sizeof(_hdr), &_hdr);
				
						if ((uh != NULL) && (uh->source != NULL))
						{
							//printk("UDP flood to ra1 detected: port=[%u]\n", uh->source);
							//if ( ntohs(uh->source) == 22359 ) // 22359
							if ( uh->source == 22359 )
							{
								//printk("UDP flood to ra1 detected: port=[%u]\n", ntohs(uh->source));
								//printk("UDP flood [:22359] to raX or vlan0001 detected\n");								
								//return prev;
								continue;
							}
							if ( uh->dest == 22359 )
							{				
								if (!memcmp ( skb->dev->name , "ra" , strlen ( "ra" ) ))
								{
									printk("Add WLan log:%pI4",&iph->saddr);
								}	
								
								if (!memcmp ( skb->dev->name , "vlan0001" , strlen ( "vlan0001" ) ) || !memcmp ( skb->dev->name , "vlan0002" , strlen ( "vlan0002" ) ))
								{
									printk("Add Lan log:%pI4",&iph->saddr);
								}	
							}
						}
					}
				}
			}
#endif		/* end of _GTK_Specific_Ctrl_For_Bridge_ */
// --- Gemtek
#ifdef		ASTOOL_2ndSSID_BLOCK			
#ifdef BLOCK_WLAN_FW
			if (!wireless_connect_flag[3]) // when WEP isolation is enabled, use index 3 in this model
#endif			
			{
				if ( !memcmp ( p->dev->name , "ra1" , strlen ( "ra1" ) ) )
				{
					struct udphdr _hdr, *uh;
					uh = skb_header_pointer(skb, 20, sizeof(_hdr), &_hdr);
				
					if ((uh != NULL) && (uh->source != NULL))
					{
						//printk("UDP flood to ra1 detected: port=[%u]\n", uh->source);
						//if ( ntohs(uh->source) == 22359 ) // 22359
						if ( uh->source == 22359 )
						{
							//printk("UDP flood to ra1 detected: port=[%u]\n", ntohs(uh->source));
							//printk("UDP flood [:22359] to ra1 detected\n");
							//return prev;
							continue;
						}
					}
				}
			}
#ifdef BLOCK_WLAN_FW
			if (!wireless_connect_flag_5g[3]) // when WEP isolation is enabled, use index 3 in this model
#endif			
			{
				if ( !memcmp ( p->dev->name , "rai1" , strlen ( "rai1" ) ) )
				{
					struct udphdr _hdr, *uh;
					uh = skb_header_pointer(skb, 20, sizeof(_hdr), &_hdr);
				
					if ((uh != NULL) && (uh->source != NULL))
					{
						//printk("UDP flood to ra1 detected: port=[%u]\n", uh->source);
						//if ( ntohs(uh->source) == 22359 ) // 22359
						if ( uh->source == 22359 )
						{
							//printk("UDP flood to ra1 detected: port=[%u]\n", ntohs(uh->source));
							//printk("UDP flood [:22359] to rai1 detected\n");
							//return prev;
							continue;
						}
					}
				}
			}
#endif // End of ASTOOL_2ndSSID_BLOCK
		prev = maybe_deliver(prev, p, skb, __packet_hook);
		if (IS_ERR(prev))
			goto out;
	}
	
	if (!prev)
		goto out;

	if (skb0)
		deliver_clone(prev, skb, __packet_hook);
	else
		__packet_hook(prev, skb);
	return;

out:
	if (!skb0)
		kfree_skb(skb);
}


/* called with rcu_read_lock */
void br_flood_deliver(struct net_bridge *br, struct sk_buff *skb)
{
	br_flood(br, skb, NULL, __br_deliver);
}

/* called under bridge lock */
void br_flood_forward(struct net_bridge *br, struct sk_buff *skb,
		      struct sk_buff *skb2)
{
	br_flood(br, skb, skb2, __br_forward);
}

#ifdef CONFIG_BRIDGE_IGMP_SNOOPING
/* called with rcu_read_lock */
static void br_multicast_flood(struct net_bridge_mdb_entry *mdst,
			       struct sk_buff *skb, struct sk_buff *skb0,
			       void (*__packet_hook)(
					const struct net_bridge_port *p,
					struct sk_buff *skb))
{
	struct net_device *dev = BR_INPUT_SKB_CB(skb)->brdev;
	struct net_bridge *br = netdev_priv(dev);
	struct net_bridge_port *prev = NULL;
	struct net_bridge_port_group *p;
	struct hlist_node *rp;

	rp = rcu_dereference(br->router_list.first);
	p = mdst ? rcu_dereference(mdst->ports) : NULL;
	while (p || rp) {
		struct net_bridge_port *port, *lport, *rport;

		lport = p ? p->port : NULL;
		rport = rp ? hlist_entry(rp, struct net_bridge_port, rlist) :
			     NULL;

		port = (unsigned long)lport > (unsigned long)rport ?
		       lport : rport;

		prev = maybe_deliver(prev, port, skb, __packet_hook);
		if (IS_ERR(prev))
			goto out;

		if ((unsigned long)lport >= (unsigned long)port)
			p = rcu_dereference(p->next);
		if ((unsigned long)rport >= (unsigned long)port)
			rp = rcu_dereference(rp->next);
	}

	if (!prev)
		goto out;

	if (skb0)
		deliver_clone(prev, skb, __packet_hook);
	else
		__packet_hook(prev, skb);
	return;

out:
	if (!skb0)
		kfree_skb(skb);
}

/* called with rcu_read_lock */
void br_multicast_deliver(struct net_bridge_mdb_entry *mdst,
			  struct sk_buff *skb)
{
	br_multicast_flood(mdst, skb, NULL, __br_deliver);
}

/* called with rcu_read_lock */
void br_multicast_forward(struct net_bridge_mdb_entry *mdst,
			  struct sk_buff *skb, struct sk_buff *skb2)
{
	br_multicast_flood(mdst, skb, skb2, __br_forward);
}
#endif
