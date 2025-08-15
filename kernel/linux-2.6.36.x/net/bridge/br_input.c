/*
 *	Handle incoming frames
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

#include <linux/slab.h>
#include <linux/kernel.h>
#include <linux/netdevice.h>
#include <linux/etherdevice.h>
#include <linux/netfilter_bridge.h>
#include "br_private.h"
#include <net/ip.h>
#include <linux/inetdevice.h>
// Gemtek gemtek_simple_login +++
#include <linux/ip.h>
#include <linux/tcp.h>
#include "gemtek_simple_login.h"

// +++ Gemtek
#define		_GTK_Specific_Ctrl_For_Bridge_
extern int ipv6_passthru_init;
extern int ipv6_passthru_enable;
#ifdef		_GTK_Specific_Ctrl_For_Bridge_
extern int lan_wlan_ac_flag;
#endif		/* end of _GTK_Specific_Ctrl_For_Bridge_ */
// --- Gemtek

// +++ Gemtek
#ifdef BLOCK_WLAN_FW
extern unsigned char *wlan_access_ssid1;
extern unsigned char *wlan_access_ssid2;
extern unsigned char *wlan_access_ssid1_5g;
extern unsigned char *wlan_access_ssid2_5g;
#endif
// --- Gemtek

//for linux 2.6.36
//#define 	mac.raw			(mac_header)
//#define	skb->nh.iph		((struct iphdr *)(skb->network_header))

extern unsigned char accept_mac[MAX_LOG_MAC][6];
extern unsigned char log_mac[MAX_LOG_MAC][6];
extern unsigned char lan_mac[6];
extern unsigned int log_timer[MAX_LOG_MAC];
extern unsigned int disconn_timer[MAX_LOG_MAC];
extern unsigned int disconn_trigger[MAX_LOG_MAC];
extern unsigned long lan_ip_add;
extern unsigned int check_mssid_mode;
extern int accept_mac_login;
extern void add_accept_mac_array(char *buf);
// Gemtek gemtek_simple_login ---
/* Bridge group multicast address 802.1d (pg 51). */
const u8 br_group_address[ETH_ALEN] = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x00 };

static int br_pass_frame_up(struct sk_buff *skb)
{
	struct net_device *indev, *brdev = BR_INPUT_SKB_CB(skb)->brdev;
	struct net_bridge *br = netdev_priv(brdev);
	struct br_cpu_netstats *brstats = this_cpu_ptr(br->stats);

	u64_stats_update_begin(&brstats->syncp);
	brstats->rx_packets++;
	brstats->rx_bytes += skb->len;
	u64_stats_update_end(&brstats->syncp);


	indev = skb->dev;
	skb->dev = brdev;
	
	DEBUGP("skb->dev->name is %s, check_mssid_mode is %d\n", skb->dev->name, check_mssid_mode);
DEBUGHONE("br_pass_frame_up!!!!!!!!!!!!!!\n");
	if(memcmp(skb->dev->name, GP_IFNAME, strlen(GP_IFNAME)) == 0 && check_mssid_mode == 1)
	{
DEBUGHONE(" br_pass_frame_up: check_mssid_mode=1!!!!!!!!!!!!!!\n");

		unsigned char empty_mac[6] = {0, 0, 0, 0, 0, 0};
		unsigned char broadcast_mac[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

		
		int i=0;
		int j=0; //Amuro +++ for accept and log mac not match.
		int log = 0;
		int pkt_type = 0;
		int tcp_dest_port = 0;
		DEBUGHONE("Problim is mac_header!!!!!!!!!!!!!!\n");
		if(skb->mac_header == NULL)
			DEBUGP("No skb->mac_header!!!!!!!!!!!!!!\n");
		DEBUGHONE("Problim is iphdr!!!!!!!!!!!!!!\n");
		if(((struct iphdr *)(skb->network_header)) == NULL)
			DEBUGP("No ((struct iphdr *)(skb->network_header))!!!!!!!!!!!!!!\n");
		pkt_type = *(skb->mac_header + 12) * 0x100 + *(skb->mac_header + 13);
		DEBUGP( " 2 : SKB dev is [%s]/[%s], br dev is [%s], packet type is [0x%04X]\n", skb->dev->name, WL1_IFNAME, br->dev->name, pkt_type);
		if(pkt_type == 0x0800)
		{
			DEBUGP(" 3 : IP  packet : skb->nh->iph->saddr : 0x%08X[%d.%d.%d.%d], skb->nh->iph->daddr : 0x%08X[%d.%d.%d.%d]\n", ((struct iphdr *)(skb->network_header))->saddr, (((struct iphdr *)(skb->network_header))->saddr >> 0) & 0xff, (((struct iphdr *)(skb->network_header))->saddr >> 8) & 0xff, (((struct iphdr *)(skb->network_header))->saddr >> 16) & 0xff, (((struct iphdr *)(skb->network_header))->saddr >> 24) & 0xff, ((struct iphdr *)(skb->network_header))->daddr, (((struct iphdr *)(skb->network_header))->daddr >> 0) & 0xff, (((struct iphdr *)(skb->network_header))->daddr >> 8) & 0xff, (((struct iphdr *)(skb->network_header))->daddr >> 16) & 0xff, (((struct iphdr *)(skb->network_header))->daddr >> 24) & 0xff);
		
			if(((struct iphdr *)(skb->network_header))->protocol == 0x06 || ((struct iphdr *)(skb->network_header))->protocol == 0x11)
			{
				tcp_dest_port = *((unsigned char *)&(((struct iphdr *)(skb->network_header))->daddr) + 4 + 2) * 0x100 + *((unsigned char *)&(((struct iphdr *)(skb->network_header))->daddr) + 4 + 2 + 1);
				DEBUGP("TCP packet with tcp_dest_port 0x%04X\n", tcp_dest_port);
			}
		}
		else if(pkt_type == 0x0806)
			DEBUGP( " 3 : ARP packet : skb->nh->iph->saddr : 0x%08X[%d.%d.%d.%d], skb->nh->iph->daddr : 0x%08X[%d.%d.%d.%d]\n", ((struct iphdr *)(skb->network_header))->saddr, (((struct iphdr *)(skb->network_header))->saddr >> 0) & 0xff, (((struct iphdr *)(skb->network_header))->saddr >> 8) & 0xff, (((struct iphdr *)(skb->network_header))->saddr >> 16) & 0xff, (((struct iphdr *)(skb->network_header))->saddr >> 24) & 0xff, ((struct iphdr *)(skb->network_header))->daddr, (((struct iphdr *)(skb->network_header))->daddr >> 0) & 0xff, (((struct iphdr *)(skb->network_header))->daddr >> 8) & 0xff, (((struct iphdr *)(skb->network_header))->daddr >> 16) & 0xff, (((struct iphdr *)(skb->network_header))->daddr >> 24) & 0xff);
		DEBUGP( " 4 : dest mac -> %02X %02X %02X %02X %02X %02X\n", *(skb->mac_header), *(skb->mac_header + 1), *(skb->mac_header + 2), *(skb->mac_header + 3), *(skb->mac_header + 4), *(skb->mac_header + 5));
		DEBUGP( " 4 : src  mac -> %02X %02X %02X %02X %02X %02X\n", *(skb->mac_header + 6), *(skb->mac_header + 7), *(skb->mac_header + 8), *(skb->mac_header + 9), *(skb->mac_header + 10), *(skb->mac_header + 11));

DEBUGHONE(" br_pass_frame_up: log mac!!!!!!!!!!!!!!\n");
		
		for(i=0;i<MAX_LOG_MAC;i++)
		{
			if(memcmp(&log_mac[i][0], skb->mac_header + 6, 6) == 0)
			{
				DEBUGP( "match for %02X %02X %02X %02X %02X %02X...don't log again!\n", log_mac[i][0], log_mac[i][1], log_mac[i][2], log_mac[i][3], log_mac[i][4], log_mac[i][5]);
				log = 1;
				break;
			}
		}
		if( log != 1)
		{
			DEBUGP( "========== log table ==========\n");
			for(i=0;i<MAX_LOG_MAC;i++)
			{
				DEBUGP( "log %d is %02X %02X %02X %02X %02X %02X!\n", i, log_mac[i][0], log_mac[i][1], log_mac[i][2], log_mac[i][3], log_mac[i][4], log_mac[i][5]);
				if(memcmp(&log_mac[i][0], empty_mac, 6) == 0)
				{
printk("Add log_mac : %02X %02X %02X %02X %02X %02X\n", log_mac[i][0], log_mac[i][1], log_mac[i][2], log_mac[i][3], log_mac[i][4], log_mac[i][5]);
					memcpy(&log_mac[i][0], skb->mac_header + 6, 6);
					DEBUGP( "add log %d for %02X %02X %02X %02X %02X %02X!\n", i, log_mac[i][0], log_mac[i][1], log_mac[i][2], log_mac[i][3], log_mac[i][4], log_mac[i][5]);
					break;
				}
				else
				{
					DEBUGP( "log %d is %02X %02X %02X %02X %02X %02X!\n", i, log_mac[i][0], log_mac[i][1], log_mac[i][2], log_mac[i][3], log_mac[i][4], log_mac[i][5]);
				}
			}
			DEBUGP( "===============================\n");
		}
		
		//if(accept_mac_login && !strcmp(skb->dev->name,"vlan1"))
			//goto packet_out;
		
		// status from disconnection to connection
		for(i=0;i<MAX_LOG_MAC;i++)
		{
			if(disconn_trigger[i]==1)
			{
				if(!memcmp(skb->mac_header + 6, accept_mac[i],6))
				{
					disconn_trigger[i]=0;
					disconn_timer[i]=0;
				}
			}
		}
	
		for(i=0;i<MAX_LOG_MAC;i++)
		{
			
			if(memcmp(&log_mac[i][0], empty_mac, 6) != 0)
			{
				DEBUGP("accept_mac[%d]  is %02X %02X %02X %02X %02X %02X!\n", i, accept_mac[i][0], accept_mac[i][1], accept_mac[i][2], accept_mac[i][3], accept_mac[i][4], accept_mac[i][5]);
				/****
					Amuro +++ to fix non-computer issue 
					the cause is that log_mac not match accept_mac because of non-computer list.
				****/
				for(j=0;j<MAX_LOG_MAC;j++)
				{
					if(memcmp(skb->mac_header + 6, accept_mac[j], 6) == 0)
					{
						DEBUGP("Allow device : Accept MAC %02X %02X %02X %02X %02X %02X\n", *(skb->mac_header + 6), *(skb->mac_header + 7), *(skb->mac_header + 8), *(skb->mac_header + 9), *(skb->mac_header + 10), *(skb->mac_header + 11));
						/* do not timeout the non_computer MAC, keep log_timer=-1 */
						/*
						if( log_timer[j] != -1 ){
							log_timer[j]=0;
						}
						*/
printk("MAC : %02X %02X %02X %02X %02X %02X goto packet_out\n", log_mac[i][0], log_mac[i][1], log_mac[i][2], log_mac[i][3], log_mac[i][4], log_mac[i][5]);
						goto packet_out;
					}
				}
				//Amuro ---			
			}
		}
/*		
		if(accept_mac_login && !strcmp(skb->dev->name,"vlan1"))
		{
			char mac_buf[60]={0};
			sprintf(mac_buf,"non_computer non_computer %02X:%02X:%02X:%02X:%02X:%02X", *(skb->mac_header + 6), *(skb->mac_header + 7), *(skb->mac_header + 8), *(skb->mac_header + 9), *(skb->mac_header + 10), *(skb->mac_header + 11));
			add_accept_mac_array(&mac_buf);
			goto packet_out;
		}
*/	

DEBUGHONE(" br_pass_frame_up: check network category!!!!!!!!!!!!!!\n");

		if((memcmp(skb->mac_header, broadcast_mac, 6) == 0))
		{
			DEBUGP( "Broadcast MAC : Accept MAC %02X %02X %02X %02X %02X %02X to LAN\n", *(skb->mac_header + 6), *(skb->mac_header + 7), *(skb->mac_header + 8), *(skb->mac_header + 9), *(skb->mac_header + 10), *(skb->mac_header + 11));			
		}
		else if((memcmp(skb->mac_header, lan_mac, 6) == 0) && (((struct iphdr *)(skb->network_header))->daddr == lan_ip_add))//Only accecpt br0  lan packet ,drop forward   packet.	
		{
			DEBUGP( "LAN MAC with  0x%08X : Accept MAC %02X %02X %02X %02X %02X %02X to LAN\n", ((struct iphdr *)(skb->network_header))->daddr, *(skb->mac_header + 6), *(skb->mac_header + 7), *(skb->mac_header + 8), *(skb->mac_header + 9), *(skb->mac_header + 10), *(skb->mac_header + 11));			
		}
		else if(pkt_type == 0x0806)
		{
			DEBUGP( "ARP Packet with  : Accept MAC %02X %02X %02X %02X %02X %02X to LAN\n", *(skb->mac_header + 6), *(skb->mac_header + 7), *(skb->mac_header + 8), *(skb->mac_header + 9), *(skb->mac_header + 10), *(skb->mac_header + 11));				
		}
		else if((pkt_type == 0x0800) && (tcp_dest_port == 80))
		{
			DEBUGP("TCP packet with port %d ---> Accept\n", tcp_dest_port);
		}

		else if((pkt_type == 0x0800) && (tcp_dest_port == 443))
		{
			DEBUGP("TCP packet with port %d ---> Accept\n", tcp_dest_port);
		}

		else if((pkt_type == 0x0800) && (tcp_dest_port == 53))
		{
			DEBUGP("UDP packet with port %d ---> Accept\n", tcp_dest_port);
		}
		else if((pkt_type == 0x0800) && (tcp_dest_port == 14688))//For easytest
		{
			DEBUGP("UDP packet with port %d ---> Accept\n", tcp_dest_port);
		}
		else if((pkt_type == 0x888e))
		{
			DEBUGP(" Accept for WPS!!\n");
			//printk(" pkt_type =[0x%x], tcp_dest_port=[%d] ---> Accept for WPS !!\n", pkt_type, tcp_dest_port);
		}
		else
		{
		
DEBUGHONE(" br_pass_frame_up: discard!!!!!!!!!!!!!!\n");		
		
		
			DEBUGP( " 4 : dest mac -> %02X %02X %02X %02X %02X %02X\n", *(skb->mac_header), *(skb->mac_header + 1), *(skb->mac_header + 2), *(skb->mac_header + 3), *(skb->mac_header + 4), *(skb->mac_header + 5));
			DEBUGP( " 4 : src  mac -> %02X %02X %02X %02X %02X %02X\n", *(skb->mac_header + 6), *(skb->mac_header + 7), *(skb->mac_header + 8), *(skb->mac_header + 9), *(skb->mac_header + 10), *(skb->mac_header + 11));
			DEBUGP("[Deny] MAC %02X %02X %02X %02X %02X %02X\n", *(skb->mac_header + 6), *(skb->mac_header + 7), *(skb->mac_header + 8), *(skb->mac_header + 9), *(skb->mac_header + 10), *(skb->mac_header + 11));

			//skb->dev = br->dev;	indev = skb->dev;
			//For 2.4
/*
	indev = skb->dev;
	skb->dev = brdev;
	skb->pkt_type = PACKET_HOST;
			//skb_push(skb, ETH_HLEN);
	skb->protocol = eth_type_trans(skb, &br->dev);
			//For 2.4
*/
			kfree_skb(skb);
DEBUGHONE(" br_pass_frame_up: ended!!!!!!!!!!!!!!\n");
			return;
		}
	}

	DEBUGP("before packet_out");

packet_out:
	return NF_HOOK(NFPROTO_BRIDGE, NF_BR_LOCAL_IN, skb, indev, NULL,
		       netif_receive_skb);
}

/* note: already called with rcu_read_lock */
int br_handle_frame_finish(struct sk_buff *skb)
{

	DEBUGP("br_handle_frame_finish");
DEBUGHONE(" br_handle_frame_finish");		
	const unsigned char *dest = eth_hdr(skb)->h_dest;
	struct net_bridge_port *p = br_port_get_rcu(skb->dev);
	struct net_bridge *br;
	struct net_bridge_fdb_entry *dst;
	struct net_bridge_mdb_entry *mdst;
	struct sk_buff *skb2;
	struct net_device *br0_dev;
  struct in_device *br0_in_dev;
  struct net *net;
	struct tcphdr _hdr, *th;
	char br0addr[16]={0}, daddr[16]={0};
	unsigned char *access_mac;
	char buf[64]={0};

// Gemtek simple_login +++
	int i=0,match=0;
  
	unsigned char empty_mac[6] = {0, 0, 0, 0, 0, 0};
// Gemtek simple_login ---

	if (!p || p->state == BR_STATE_DISABLED)
		goto drop;

	/* insert into forwarding database after filtering to avoid spoofing */
	br = p->br;
	br_fdb_update(br, p, eth_hdr(skb)->h_source);

	
DEBUGHONE(" br_handle_frame_finish  A");

// +++ Gemtek
	if (skb->protocol == htons(ETH_P_IPV6))
	{
		// +++ Gemtek --- when bridge mode, Win 7 (Vista) PC with IPv6 connecting with 
		// ra0 SSID (more than one SSID enabled) vs wired side IPv6 router will have problem
		if (ipv6_passthru_init && ipv6_passthru_enable)
		{
			br_flood_forward(br, skb, 0);
			goto out;
		}	
	}
// --- Gemtek

	if (is_multicast_ether_addr(dest) &&
	    br_multicast_rcv(br, p, skb))
		goto drop;

	if (p->state == BR_STATE_LEARNING)
		goto drop;

	BR_INPUT_SKB_CB(skb)->brdev = br->dev;

	
DEBUGHONE(" br_handle_frame_finish  B");	
	/* The packet skb2 goes to the local host (NULL to skip). */
	skb2 = NULL;

	if (br->dev->flags & IFF_PROMISC)
		skb2 = skb;

	dst = NULL;

	if (is_multicast_ether_addr(dest)) {
		mdst = br_mdb_get(br, skb);
		if (mdst || BR_INPUT_SKB_CB_MROUTERS_ONLY(skb)) {
			if ((mdst && !hlist_unhashed(&mdst->mglist)) ||
			    br_multicast_is_router(br))
				skb2 = skb;
			br_multicast_forward(mdst, skb, skb2);
			skb = NULL;
			if (!skb2)
				goto out;
		} else
			skb2 = skb;

		br->dev->stats.multicast++;
	} else if ((dst = __br_fdb_get(br, dest)) && dst->is_local) {
		skb2 = skb;
		/* Do not forward the packet since it's local. */
		skb = NULL;
		
		// +++ 2015/3/9 Gemtek-> Wlan can not access login page when isolation is enabled.
		#ifdef BLOCK_WLAN_FW
		if(skb2){
			if(!wlan_access_ssid1 && !strcmp(skb2->dev->name,"ra0")){
				th = skb_header_pointer(skb2, ip_hdrlen(skb2), sizeof(_hdr), &_hdr);
				if(th && th->syn && th->dest && (htons(th->dest) == 80)){
					memset(br0addr,0,sizeof(br0addr));
					memset(daddr,0,sizeof(daddr));
					br0_dev = dev_get_by_name(&init_net,"br0");
					br0_in_dev = in_dev_get(br0_dev);
					sprintf(br0addr,"%pI4",&br0_in_dev->ifa_list->ifa_address);
					sprintf(daddr,"%pI4",&ip_hdr(skb2)->daddr);
					if(!strcmp(br0addr,daddr)){
						goto drop;
					}
				}			
			}
			else if(!wlan_access_ssid2 && !strcmp(skb2->dev->name,"ra1")){
				th = skb_header_pointer(skb2, ip_hdrlen(skb2), sizeof(_hdr), &_hdr);
				if(th && th->syn && th->dest && (htons(th->dest) == 80)){
					memset(br0addr,0,sizeof(br0addr));
					memset(daddr,0,sizeof(daddr));
					br0_dev = dev_get_by_name(&init_net,"br0");
					br0_in_dev = in_dev_get(br0_dev);
					sprintf(br0addr,"%pI4",&br0_in_dev->ifa_list->ifa_address);
					sprintf(daddr,"%pI4",&ip_hdr(skb2)->daddr);
					if(!strcmp(br0addr,daddr)){
						goto drop;
					}
				}				
			}
			else if(!wlan_access_ssid1_5g && !strcmp(skb2->dev->name,"rai0")){
				th = skb_header_pointer(skb2, ip_hdrlen(skb2), sizeof(_hdr), &_hdr);
				if(th && th->syn && th->dest && (htons(th->dest) == 80)){
					memset(br0addr,0,sizeof(br0addr));
					memset(daddr,0,sizeof(daddr));
					br0_dev = dev_get_by_name(&init_net,"br0");
					br0_in_dev = in_dev_get(br0_dev);
					sprintf(br0addr,"%pI4",&br0_in_dev->ifa_list->ifa_address);
					sprintf(daddr,"%pI4",&ip_hdr(skb2)->daddr);
					if(!strcmp(br0addr,daddr)){
						goto drop;
					}
				}				
			}
			else if(!wlan_access_ssid2_5g && !strcmp(skb2->dev->name,"rai1")){
				th = skb_header_pointer(skb2, ip_hdrlen(skb2), sizeof(_hdr), &_hdr);
				if(th && th->syn && th->dest && (htons(th->dest) == 80)){
					memset(br0addr,0,sizeof(br0addr));
					memset(daddr,0,sizeof(daddr));
					br0_dev = dev_get_by_name(&init_net,"br0");
					br0_in_dev = in_dev_get(br0_dev);
					sprintf(br0addr,"%pI4",&br0_in_dev->ifa_list->ifa_address);
					sprintf(daddr,"%pI4",&ip_hdr(skb2)->daddr);
					if(!strcmp(br0addr,daddr)){
						goto drop;
					}
				}				
			}
		}
		#endif
		// --- Gemtek
		#ifdef		_GTK_Specific_Ctrl_For_Bridge_
		if (lan_wlan_ac_flag != 3) // block access from acpli0 or apclii0
		{
			if(skb2)
			{
				if(!strcmp(skb2->dev->name,"apcli0") || !strcmp(skb2->dev->name,"apclii0"))
				{
					th = skb_header_pointer(skb2, ip_hdrlen(skb2), sizeof(_hdr), &_hdr);
					if(th)
					{
						if(th->syn)
						{
							if(th->dest)
							{
								if(htons(th->dest) == 80)
								{
									memset(br0addr,0,sizeof(br0addr));
									memset(daddr,0,sizeof(daddr));
									br0_dev = dev_get_by_name(&init_net,"br0");
									br0_in_dev = in_dev_get(br0_dev);
									sprintf(br0addr,"%pI4",&br0_in_dev->ifa_list->ifa_address);
									sprintf(daddr,"%pI4",&ip_hdr(skb2)->daddr);
									if(!strcmp(br0addr,daddr))
									{
										access_mac = eth_hdr(skb2)->h_source;
										sprintf(buf,"GTKApcliAccessMac:%02x:%02x:%02x:%02x:%02x:%02x\n",access_mac[0],access_mac[1],access_mac[2],access_mac[3],access_mac[4],access_mac[5]);
										printk(buf);
									}
								}
							}
						}
					}
				}
			}
		}
		#endif
	}

DEBUGHONE(" br_handle_frame_finish  C");	
	// Gemtek gemtek_simple_login +++
	DEBUGP("before gemtek simple login");
	
	if(skb)
	{
	if(memcmp(skb->dev->name, GP_IFNAME, strlen(GP_IFNAME)) == 0 && check_mssid_mode == 1)
	{
	  for( i=0;i<MAX_LOG_MAC;i++)
		{ 
			match =0;			
			if(memcmp(&accept_mac[i][0], empty_mac, 6) != 0)
			{				
				if(memcmp(skb->mac_header + 6, accept_mac[i], 6) == 0)
				{  					
					match=1;
					break;
				}
			}
		}
		if (!match) 
		{	
			kfree_skb(skb);
			goto out;
		}	
	}	
	}
	// Gemtek gemtek_simple_login ---
DEBUGHONE(" br_handle_frame_finish  D");	
	DEBUGP("after gemtek simple login");
	
	if (skb) {
		if (dst)
			br_forward(dst->dst, skb, skb2);
		else
			br_flood_forward(br, skb, skb2);
	}

	if (skb2)
		return br_pass_frame_up(skb2);
DEBUGHONE(" br_handle_frame_finish  E");
out:
	return 0;
drop:
	kfree_skb(skb);
	goto out;
}

/* note: already called with rcu_read_lock */
static int br_handle_local_finish(struct sk_buff *skb)
{
	struct net_bridge_port *p = br_port_get_rcu(skb->dev);

	br_fdb_update(p->br, p, eth_hdr(skb)->h_source);
	return 0;	 /* process further */
}

/* Does address match the link local multicast address.
 * 01:80:c2:00:00:0X
 */
static inline int is_link_local(const unsigned char *dest)
{
	__be16 *a = (__be16 *)dest;
	static const __be16 *b = (const __be16 *)br_group_address;
	static const __be16 m = cpu_to_be16(0xfff0);

	return ((a[0] ^ b[0]) | (a[1] ^ b[1]) | ((a[2] ^ b[2]) & m)) == 0;
}

/*
 * Return NULL if skb is handled
 * note: already called with rcu_read_lock
 */
struct sk_buff *br_handle_frame(struct sk_buff *skb)
{
	struct net_bridge_port *p;
	const unsigned char *dest = eth_hdr(skb)->h_dest;
	int (*rhook)(struct sk_buff *skb);

	if (skb->pkt_type == PACKET_LOOPBACK)
		return skb;

	if (!is_valid_ether_addr(eth_hdr(skb)->h_source))
		goto drop;

	skb = skb_share_check(skb, GFP_ATOMIC);
	if (!skb)
		return NULL;

	p = br_port_get_rcu(skb->dev);

	if (unlikely(is_link_local(dest))) {
		/* Pause frames shouldn't be passed up by driver anyway */
		if (skb->protocol == htons(ETH_P_PAUSE))
			goto drop;

		/* If STP is turned off, then forward */
		if (p->br->stp_enabled == BR_NO_STP && dest[5] == 0)
			goto forward;

		if (NF_HOOK(NFPROTO_BRIDGE, NF_BR_LOCAL_IN, skb, skb->dev,
			    NULL, br_handle_local_finish))
			return NULL;	/* frame consumed by filter */
		else
			return skb;	/* continue processing */
	}

forward:
	switch (p->state) {
	case BR_STATE_FORWARDING:
		rhook = rcu_dereference(br_should_route_hook);
		if (rhook != NULL) {
			if (rhook(skb))
				return skb;
			dest = eth_hdr(skb)->h_dest;
		}
		/* fall through */
	case BR_STATE_LEARNING:
		if (!compare_ether_addr(p->br->dev->dev_addr, dest))
			skb->pkt_type = PACKET_HOST;

		NF_HOOK(NFPROTO_BRIDGE, NF_BR_PRE_ROUTING, skb, skb->dev, NULL,
			br_handle_frame_finish);
		break;
	default:
drop:
		kfree_skb(skb);
	}
	return NULL;
}
