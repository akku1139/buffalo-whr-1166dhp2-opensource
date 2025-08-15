/* dnsmasq is Copyright (c) 2000 - 2005 Simon Kelley

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; version 2 dated June, 1991.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.
*/

/* Author's email: simon@thekelleys.org.uk */

#include "dnsmasq.h"
#include "nvram_lib.h"		// Cash
#include "get_info.h"           // Jayo 2009/10/22 : for getWanConnectionStatus()

int ip_matched = 0;				// Cash 2006-12-22
static char src_ip_cache[16]={0};
static int src_ip_match;
static char PPPoEIP_cache[16]={0};
static POSTROUTING_MPPPoE_DNS_flag = 0;

static struct frec *frec_list;

static struct frec *get_new_frec(time_t now);
static struct frec *lookup_frec(unsigned short id);
static struct frec *lookup_frec_by_sender(unsigned short id,
					  union mysockaddr *addr,
					  unsigned int crc);
static unsigned short get_id(void);
static void free_frec(struct frec *f);
static struct randfd *allocate_rfd(int family, struct daemon * daemon);

/* May be called more than once. */
void forward_init(int first)
{
  struct frec *f;
  
  if (first)
    frec_list = NULL;
  for (f = frec_list; f; f = f->next)
    f->new_id = 0;
}

/* Send a UDP packet with it's source address set as "source" 
   unless nowild is true, when we just send it with the kernel default */
static void send_from(int fd, int nowild, char *packet, int len, 
		      union mysockaddr *to, struct all_addr *source,
		      unsigned int iface)
{
  struct msghdr msg;
  struct iovec iov[1]; 
  union {
    struct cmsghdr align; /* this ensures alignment */
#if defined(IP_PKTINFO)
    char control[CMSG_SPACE(sizeof(struct in_pktinfo))];
#elif defined(IP_SENDSRCADDR)
    char control[CMSG_SPACE(sizeof(struct in_addr))];
#endif
#ifdef HAVE_IPV6
    char control6[CMSG_SPACE(sizeof(struct in6_pktinfo))];
#endif
  } control_u;

  iov[0].iov_base = packet;
  iov[0].iov_len = len;

  msg.msg_control = NULL;
  msg.msg_controllen = 0;
  msg.msg_flags = 0;
  msg.msg_name = to;
  msg.msg_namelen = sa_len(to);
  msg.msg_iov = iov;
  msg.msg_iovlen = 1;
  
  if (!nowild)
    {
      struct cmsghdr *cmptr;
      msg.msg_control = &control_u;
      msg.msg_controllen = sizeof(control_u);
      cmptr = CMSG_FIRSTHDR(&msg);

      if (to->sa.sa_family == AF_INET)
	{
#if defined(IP_PKTINFO)
	  struct in_pktinfo *pkt = (struct in_pktinfo *)CMSG_DATA(cmptr);
	  pkt->ipi_ifindex = 0;
	  pkt->ipi_spec_dst = source->addr.addr4;
	  msg.msg_controllen = cmptr->cmsg_len = CMSG_LEN(sizeof(struct in_pktinfo));
	  cmptr->cmsg_level = SOL_IP;
	  cmptr->cmsg_type = IP_PKTINFO;
#elif defined(IP_SENDSRCADDR)
	  struct in_addr *a = (struct in_addr *)CMSG_DATA(cmptr);
	  *a = source->addr.addr4;
	  msg.msg_controllen = cmptr->cmsg_len = CMSG_LEN(sizeof(struct in_addr));
	  cmptr->cmsg_level = IPPROTO_IP;
	  cmptr->cmsg_type = IP_SENDSRCADDR;
#endif
	}
      
#ifdef HAVE_IPV6
      else
	{
	  struct in6_pktinfo *pkt = (struct in6_pktinfo *)CMSG_DATA(cmptr);
	  pkt->ipi6_ifindex = iface; /* Need iface for IPv6 to handle link-local addrs */
	  pkt->ipi6_addr = source->addr.addr6;
	  msg.msg_controllen = cmptr->cmsg_len = CMSG_LEN(sizeof(struct in6_pktinfo));
	  cmptr->cmsg_type = IPV6_PKTINFO;
	  cmptr->cmsg_level = IPV6_LEVEL;
	}
#endif
    }
  
 retry:
  if (sendmsg(fd, &msg, 0) == -1)
    {
      /* certain Linux kernels seem to object to setting the source address in the IPv6 stack
	 by returning EINVAL from sendmsg. In that case, try again without setting the
	 source address, since it will nearly alway be correct anyway.  IPv6 stinks. */
      if (errno == EINVAL && msg.msg_controllen)
	{
	  msg.msg_controllen = 0;
	  goto retry;
	}
      if (retry_send())
	goto retry;
    }
}
          
static unsigned short search_servers(struct daemon *daemon, time_t now, struct all_addr **addrpp, 
				     unsigned short qtype, char *qdomain, int *type, char **domain)
			      
{
  /* If the query ends in the domain in one of our servers, set
     domain to point to that name. We find the largest match to allow both
     domain.org and sub.domain.org to exist. */
  
  unsigned int namelen = strlen(qdomain);
  unsigned int matchlen = 0;
  struct server *serv;
  unsigned short flags = 0;
  
  for (serv = daemon->servers; serv; serv=serv->next)
    /* domain matches take priority over NODOTS matches */
    if ((serv->flags & SERV_FOR_NODOTS) && *type != SERV_HAS_DOMAIN && !strchr(qdomain, '.'))
      {
	unsigned short sflag = serv->addr.sa.sa_family == AF_INET ? F_IPV4 : F_IPV6; 
	*type = SERV_FOR_NODOTS;
	if (serv->flags & SERV_NO_ADDR)
	  flags = F_NXDOMAIN;
	else if (serv->flags & SERV_LITERAL_ADDRESS) 
	  { 
	    if (sflag & qtype)
	      {
		flags = sflag;
		if (serv->addr.sa.sa_family == AF_INET) 
		  *addrpp = (struct all_addr *)&serv->addr.in.sin_addr;
#ifdef HAVE_IPV6
		else
		  *addrpp = (struct all_addr *)&serv->addr.in6.sin6_addr;
#endif 
	      }
	    else if (!flags)
	      flags = F_NOERR;
	  } 
      }
    else if (serv->flags & SERV_HAS_DOMAIN)
      {
	unsigned int domainlen = strlen(serv->domain);
	if (namelen >= domainlen &&
	    hostname_isequal(qdomain + namelen - domainlen, serv->domain) &&
	    domainlen >= matchlen)
	  {
	    unsigned short sflag = serv->addr.sa.sa_family == AF_INET ? F_IPV4 : F_IPV6;
	    *type = SERV_HAS_DOMAIN;
	    *domain = serv->domain;
	    matchlen = domainlen;
	    if (serv->flags & SERV_NO_ADDR)
	      flags = F_NXDOMAIN;
	    else if (serv->flags & SERV_LITERAL_ADDRESS)
	      {
		if ((sflag | F_QUERY ) & qtype)
		  {
		    flags = qtype;
		    if (serv->addr.sa.sa_family == AF_INET) 
		      *addrpp = (struct all_addr *)&serv->addr.in.sin_addr;
#ifdef HAVE_IPV6
		    else
		      *addrpp = (struct all_addr *)&serv->addr.in6.sin6_addr;
#endif
		  }
		else if (!flags)
		  flags = F_NOERR;
	      }
	  } 
      }

  if (flags & ~(F_NOERR | F_NXDOMAIN)) /* flags set here means a literal found */
    {
      if (flags & F_QUERY)
	log_query(F_CONFIG | F_FORWARD | F_NEG, qdomain, NULL, 0, NULL, 0);
      else
	log_query(F_CONFIG | F_FORWARD | flags, qdomain, *addrpp, 0, NULL, 0);
    }
  else if (qtype && (daemon->options & OPT_NODOTS_LOCAL) && !strchr(qdomain, '.'))
    flags = F_NXDOMAIN;
    
  if (flags == F_NXDOMAIN && check_for_local_domain(qdomain, now, daemon))
    flags = F_NOERR;

  if (flags == F_NXDOMAIN || flags == F_NOERR)
    log_query(F_CONFIG | F_FORWARD | F_NEG | qtype | (flags & F_NXDOMAIN), qdomain, NULL, 0, NULL, 0);

  return  flags;
}

/*Cash for select send dns request or not 2006-12-12 */

/*This function is for wildcard match	2006-12-22	*/
int WildMatch(char *pat, char *str) {
	switch (*pat) {
      		case '\0':
         			return !*str;
      		case '*' :
         			return WildMatch(pat+1, str) || *str && WildMatch(pat, str+1);
      		case '?' :
         			return *str && (*str != '.') && WildMatch(pat+1, str+1);
      		default  :
         			return (*str == *pat) && WildMatch(pat+1, str+1);
   	} /* endswitch */
}


int send_dns_request(char *domain_name, char * dns_server) {
	char dhcpc_dns1[20];
	char dhcpc_dns2[20];
	char dhcpc_dns3[20];
	char dhcpc_domain1[32];
	char dhcpc_domain2[32];
	char dhcpc_domain3[32];
	char dhcpc_domain4[32];
	char router_bridge[3];
	char lan_ip[20];
	int domain_match = 0;
	int server_match = 0;
	
	memset(dhcpc_dns1, '\0', sizeof(dhcpc_dns1));
	memset(dhcpc_dns2, '\0', sizeof(dhcpc_dns2));
	memset(dhcpc_dns3, '\0', sizeof(dhcpc_dns3));
	memset(dhcpc_domain1, '\0', sizeof(dhcpc_domain1));
	memset(dhcpc_domain2, '\0', sizeof(dhcpc_domain2));
	memset(dhcpc_domain3, '\0', sizeof(dhcpc_domain3));
	memset(dhcpc_domain4, '\0', sizeof(dhcpc_domain4));
	memset(router_bridge, '\0', sizeof(router_bridge));
	memset(lan_ip, '\0', sizeof(lan_ip));
	
	strcpy(dhcpc_dns1, nvram_safe_get("dhcpc_dns1"));
	strcpy(dhcpc_dns2, nvram_safe_get("dhcpc_dns2"));
	strcpy(dhcpc_dns3, nvram_safe_get("dhcpc_dns3"));
	strcpy(dhcpc_domain1, nvram_safe_get("dhcpc_domain1"));
	strcpy(dhcpc_domain2, nvram_safe_get("dhcpc_domain2"));
	strcpy(dhcpc_domain3, nvram_safe_get("dhcpc_domain3"));
	strcpy(dhcpc_domain4, nvram_safe_get("dhcpc_domain4"));
	strcpy(router_bridge, nvram_safe_get("router_bridge"));
	strcpy(lan_ip, nvram_safe_get("lan_ip"));
	
	if(!strcmp(router_bridge, "0"))	// router mode
		return 1;
	
	/*match for dns server adderss*/
	if(strlen(dhcpc_dns1) > 4)
		if(!strcmp(dns_server, dhcpc_dns1))
			server_match = 1;
	
	if(strlen(dhcpc_dns2) > 4)
		if(!strcmp(dns_server, dhcpc_dns2))
			server_match = 1;
	
	if(strlen(dhcpc_dns3) > 4)
		if(!strcmp(dns_server, dhcpc_dns3))
			server_match = 1;
	
//	syslog(LOG_DEBUG, "dns_server [%s]  ip_matched: %d   server_match: %d", dns_server, ip_matched, server_match);
	/* Match the restricted ip, all dns query send to dhcp dns server
	Once the source ip is the restricted ip then just match the dns server ip, if dhcp dns server, send it, or not send it....*/
	if(ip_matched == 1){
		if(server_match == 1)
			return 1;
		else
			return 0;
	}
	
	/* Match domain name*/
	domain_match = WildMatch(dhcpc_domain1, domain_name) | WildMatch(dhcpc_domain2, domain_name) | WildMatch(dhcpc_domain3, domain_name) | WildMatch(dhcpc_domain4, domain_name);
//	syslog(LOG_DEBUG, "wildcard match %d %d %d %d %d", WildMatch(dhcpc_domain1, domain_name), WildMatch(dhcpc_domain2, domain_name), WildMatch(dhcpc_domain3, domain_name), WildMatch(dhcpc_domain4, domain_name), domain_match);
	
	if(server_match == 1 && domain_match == 1)	/*Send special domain query to pppoe dns server*/
		return 1;
	else if (server_match == 0 && domain_match == 0)	/* Send normal query to normal server */
		return 1;
	else
		return 0;
}	
//Gemtek add for ConnectSafe function
int getpeermac_by_ip(char * ip,char * mac_addr)
{
	int sd,rc;
	struct arpreq arpreq;
  struct sockaddr_in *sin;
  struct in_addr ina;
  unsigned char *hw_addr;
  int i=0;
  
  sd = socket(AF_INET, SOCK_DGRAM, 0);
  if (sd < 0)
  {
  	return 0;
  }  
  memset(&arpreq, 0, sizeof(struct arpreq));
  sin = (struct sockaddr_in *) &arpreq.arp_pa;
  memset(sin, 0, sizeof(struct sockaddr_in));
  sin->sin_family = AF_INET;
  ina.s_addr = inet_addr(ip);
  memcpy(&sin->sin_addr, (char *)&ina, sizeof(struct in_addr));  
  strcpy(arpreq.arp_dev, "br0");
  rc = ioctl(sd, SIOCGARP, &arpreq); 
  if (rc < 0)
  {
  	close(sd);
  	return 0;
  }
  else
  {
  	hw_addr = (unsigned char *) arpreq.arp_ha.sa_data;  	
		for(i=0;i<5;i++)
		{
			if(hw_addr[i] <= 0xF)
				sprintf(mac_addr,"%s0%x:",mac_addr,hw_addr[i]);
			else
				sprintf(mac_addr,"%s%x:",mac_addr,hw_addr[i]);
		}
		if(hw_addr[i] <= 0xF)
			sprintf(mac_addr,"%s0%x",mac_addr,hw_addr[i]);
		else
			sprintf(mac_addr,"%s%x",mac_addr,hw_addr[i]);
  	
  	close(sd);
  	return 1;
  }
  return 0;
}
//Gemtek end

char *netmask_ipaddr(int netmask)
{
	if(netmask==8)
		return "255.0.0.0";
	else if(netmask==9)
		return "255.128.0.0";
	else if(netmask==10)
		return "255.192.0.0";
	else if(netmask==11)
		return "255.224.0.0";
	else if(netmask==12)
		return "255.240.0.0";
	else if(netmask==13)
		return "255.248.0.0";
	else if(netmask==14)
		return "255.252.0.0";
	else if(netmask==15)
		return "255.254.0.0";
	else if(netmask==16)
		return "255.255.0.0";
	else if(netmask==17)
		return "255.255.128.0";
	else if(netmask==18)
		return "255.255.192.0";
	else if(netmask==19)
		return "255.255.224.0";
	else if(netmask==20)
		return "255.255.240.0";
	else if(netmask==21)
		return "255.255.248.0";
	else if(netmask==22)
		return "255.255.252.0";
	else if(netmask==23)
		return "255.255.254.0";
	else if(netmask==24)
		return "255.255.255.0";
	else if(netmask==25)
		return "255.255.255.128";
	else if(netmask==26)
		return "255.255.255.192";
	else if(netmask==27)
		return "255.255.255.224";
	else if(netmask==28)
		return "255.255.255.240";
	else if(netmask==29)
		return "255.255.255.248";
	else if(netmask==30)
		return "255.255.255.252";
	else if(netmask==31)
		return "255.255.255.254";
	else if(netmask==32)
		return "255.255.255.255";
}

/* returns new last_server */	
static void forward_query(struct daemon *daemon, int udpfd, union mysockaddr *udpaddr,
			  struct all_addr *dst_addr, unsigned int dst_iface,
			  HEADER *header, int plen, time_t now)
{
  struct frec *forward;
  char *domain = NULL;
  int type = 0;
  struct all_addr *addrp = NULL;
  unsigned short flags = 0;
  unsigned short gotname = extract_request(header, (unsigned int)plen, daemon->namebuff, NULL);
  struct server *start = NULL;
  unsigned int crc = questions_crc(header,(unsigned int)plen, daemon->namebuff);
  int i,j;
  char ruleName[64]={0};
  char ruleType[8]={0};
  char ruleDstType[8]={0};
  char ruleData[128]={0};
  char nvram_name[32]={0},nvram_name2[32]={0};
  char PPPoEMode[10]={0},PPPoEState[2]={0};
  char cmd[128]={0};
  char src_addr[15]={0}, netmask[15]={0}, *p;
  char *src_ip[4], *netmask_ip[4], *udpaddr_ip[4];
  int default_pppoe = atoi((char*)nvram_safe_get("PPPoEDefault"));
  int routeNum = atoi(nvram_safe_get("PPPoERouteNum"));

  //syslog(LOG_DEBUG, "daemon->namebuff %s", daemon->namebuff); // Cash
  //syslog(LOG_DEBUG, "test nvram: %s", nvram_get("lan_ip"));   // Cash
  //printf("daemon->namebuff=%s******************\n", daemon->namebuff);
  //printf("udpaddr=%s******************\n", inet_ntoa(udpaddr->in.sin_addr));
  /* may be  recursion not speced or no servers available. */

  if (!header->rd || !daemon->servers)
    forward = NULL;
  else if ((forward = lookup_frec_by_sender(ntohs(header->id), udpaddr, crc)))
    {
      /* retry on existing query, send to all available servers  */
      domain = forward->sentto->domain;
      #if 0 //GTK modify. Enable strict order, do not send to all available servers.
      if (!(daemon->options & OPT_ORDER))
	{
	  forward->forwardall = 1;
	  daemon->last_server = NULL;
	}
	    #endif
      type = forward->sentto->flags & SERV_TYPE;
      if (!(start = forward->sentto->next))
	start = daemon->servers; /* at end of list, recycle */
      header->id = htons(forward->new_id);
    }
  else 
    {
      if (gotname)
	flags = search_servers(daemon, now, &addrp, gotname, daemon->namebuff, &type, &domain);
      
      if (!flags && !(forward = get_new_frec(now)))
	/* table full - server failure. */
	flags = F_NEG;
      
      if (forward)
	{
	  forward->source = *udpaddr;
	  forward->dest = *dst_addr;
	  forward->iface = dst_iface;
	  forward->new_id = get_id();
	  forward->fd = udpfd;
	  forward->orig_id = ntohs(header->id);
	  forward->crc = crc;
	  forward->reply_count = 0;
	  forward->srv_fail_count = 0;
//GTK modify. Set forward->forwardall=0. Do not send to all available servers.
//#ifdef FORWARDALL
//	  forward->forwardall = 1;					// Ben forward DNS to all servers for BC 960626
//#else
	  forward->forwardall = 0;
//#endif
	  header->id = htons(forward->new_id);

	  /* In strict_order mode, or when using domain specific servers
	     always try servers in the order specified in resolv.conf,
	     otherwise, use the one last known to work. */
	  
	  //GTK modify. Do not send to all available servers.
	  //if (type != 0  || (daemon->options & OPT_ORDER))
	    start = daemon->servers;
	  //else if (!(start = daemon->last_server))
	  //  {
	  //    start = daemon->servers;
	  //    forward->forwardall = 1;
	  //  }
	}
    }
  /* check for send errors here (no route to host) 
     if we fail to send to all nameservers, send back an error
     packet straight away (helps modem users when offline)  */

  if (!flags && forward)
    {
      struct server *firstsentto = start;
      int forwarded = 0;

			//Gemtek add for ConnectSafe function, ConnectSafe dns must be the first and second dns server
			int C_Level = atoi(nvram_safe_get("ConnectSafe_Filtering_Level"));			
			if(daemon->servers && (C_Level >= 1 && C_Level <= 3))
			{
				struct server *temp = start;
				int skip_ConnectSafe_dns=0;
				int i=0,j=0;
				char *delim="*";
				char *p,*q;
				char nvram_buf[64] = {0};
				char mac_addr[32] = {0};
				char temp_buf[1024]={0};
				
				//skip ConnectSafe dns
				if(C_Level == 1)
				{
					if(!strcmp(inet_ntoa(temp->addr.in.sin_addr),"198.153.192.22"))
						temp = temp->next;
					if(!strcmp(inet_ntoa(temp->addr.in.sin_addr),"198.153.194.22"))
						temp = temp->next;
				}
				else if(C_Level == 2)
				{
					if(!strcmp(inet_ntoa(temp->addr.in.sin_addr),"198.153.192.32"))
						temp = temp->next;
					if(!strcmp(inet_ntoa(temp->addr.in.sin_addr),"198.153.194.32"))
						temp = temp->next;
				}
				else if(C_Level == 3)
				{
					if(!strcmp(inet_ntoa(temp->addr.in.sin_addr),"198.153.192.42"))
						temp = temp->next;
					if(!strcmp(inet_ntoa(temp->addr.in.sin_addr),"198.153.194.42"))
						temp = temp->next;
				}
				if(temp == NULL) //no dns
					return;
				
				//check domain name
				for(i=0;i<strlen(daemon->namebuff);i++)
					*(daemon->namebuff+i)=tolower(*(daemon->namebuff+i));
				for(i=1;i<=20;i++)
				{
					sprintf(nvram_buf,"Websites_Excluded_Filter%d",i);
					if(strcmp(nvram_safe_get(nvram_buf),"") && strlen(daemon->namebuff)>0)
					{
						memset(temp_buf,0,sizeof(temp_buf));
						sprintf(temp_buf,"%s",nvram_safe_get(nvram_buf));
						for(j=0;j<strlen(temp_buf);j++)
							temp_buf[j]=tolower(temp_buf[j]);
						if(temp_buf[0]=='*' && temp_buf[strlen(temp_buf)-1]=='*')
						{
							if((p=strtok(temp_buf,delim)))
							{
								if((q=strstr(daemon->namebuff,p)))
								{
									skip_ConnectSafe_dns=1;
									q=q+strlen(p);
									while((p=strtok(NULL,delim)))
									{
										if(q>(daemon->namebuff+strlen(daemon->namebuff)-1))
										{
											skip_ConnectSafe_dns=0;
											break;
										}
										if(!(q=strstr(q,p)))
										{
											skip_ConnectSafe_dns=0;
											break;
										}
										q=q+strlen(p);
									}
								}
							}
						}
						else if(temp_buf[0]=='*')
						{
							if((p=strtok(temp_buf,delim)))
							{
								if((q=strstr(daemon->namebuff,p)))
								{
									skip_ConnectSafe_dns=1;
									q=q+strlen(p);
									while((p=strtok(NULL,delim)))
									{
										if(q>(daemon->namebuff+strlen(daemon->namebuff)-1))
										{
											skip_ConnectSafe_dns=0;
											break;
										}
										if(!(q=strstr(q,p)))
										{
											skip_ConnectSafe_dns=0;
											break;
										}
										q=q+strlen(p);
									}
									if(q-1==(daemon->namebuff+strlen(daemon->namebuff)-1) && skip_ConnectSafe_dns==1)
									{
										skip_ConnectSafe_dns=1;
										break;
									}
									else
										skip_ConnectSafe_dns=0;
								}
							}
						}
						else if(temp_buf[strlen(temp_buf)-1]=='*')
						{
							if((p=strtok(temp_buf,delim)))
							{
								if(memcmp(daemon->namebuff,p,strlen(p))==0)
								{
									skip_ConnectSafe_dns=1;
									q=daemon->namebuff+strlen(p);
									while((p=strtok(NULL,delim)))
									{
										if(q>(daemon->namebuff+strlen(daemon->namebuff)-1))
										{
											skip_ConnectSafe_dns=0;
											break;
										}
										if(!(q=strstr(q,p)))
										{
											skip_ConnectSafe_dns=0;
											break;
										}
										q=q+strlen(p);
									}
								}
							}
						}
						else
						{
							if((p=strtok(temp_buf,delim)))
							{
								if(memcmp(daemon->namebuff,p,strlen(p))==0)
								{
									skip_ConnectSafe_dns=1;
									q=q+strlen(p);
									while((p=strtok(NULL,delim)))
									{
										if(q>(daemon->namebuff+strlen(daemon->namebuff)-1))
										{
											skip_ConnectSafe_dns=0;
											break;
										}
										if(!(q=strstr(q,p)))
										{
											skip_ConnectSafe_dns=0;
											break;
										}
										q=q+strlen(p);
									}
									if(q-1==(daemon->namebuff+strlen(daemon->namebuff)-1) && skip_ConnectSafe_dns==1)
									{
										skip_ConnectSafe_dns=1;
										break;
									}
									else
										skip_ConnectSafe_dns=0;
								}
							}					
						}
					}
				}
				
				
				//check mac address
				if(skip_ConnectSafe_dns == 0 && getpeermac_by_ip(inet_ntoa(udpaddr->in.sin_addr),&mac_addr) == 1)
				{
					for(i=1;i<=20;i++)
					{
						char buf[128] = {0};
						int j=0;
						sprintf(nvram_buf,"Computers_Excluded_Filter%d",i);
						sprintf(buf,"%s",nvram_safe_get(nvram_buf));	
						
						for(j=0;j<strlen(buf);j++)
							buf[j] = tolower(buf[j]);
						if(strcmp(buf,"") && !strcasecmp(mac_addr,buf))
						{
							skip_ConnectSafe_dns=1;
							break;
						}			
					}
				}
				
				if(skip_ConnectSafe_dns == 1)
				{
					start = temp;
				}
			}
			//Gemtek end


      while (1)
	{ 
	  /* only send to servers dealing with our domain.
	     domain may be NULL, in which case server->domain 
	     must be NULL also. */
//mppp+++
		 header->ra = 0;
		 header->rcode = NOERROR;
//mppp---
		 
    if(!strcmp(nvram_safe_get("WanIPAssignment"),"2"))//wan mode is pppoe.
		{
			src_ip_match = 0;
			for(i=1 ; i<=routeNum ; i++)
			{
				memset(ruleType, 0 ,sizeof(ruleType));
				memset(ruleDstType,0,sizeof(ruleDstType));
				memset(ruleData,0,sizeof(ruleData));
				memset(ruleName,0,sizeof(ruleName));
				memset(nvram_name,0,sizeof(nvram_name));
				sprintf(nvram_name,"PPPoERouteRule%dData",i);
				strcpy(ruleData, nvram_safe_get(nvram_name));
				memset(nvram_name,0,sizeof(nvram_name));
				sprintf(nvram_name,"PPPoERouteRule%dType",i);
				strcpy(ruleType,nvram_safe_get(nvram_name));
				memset(nvram_name,0,sizeof(nvram_name));
				sprintf(nvram_name,"PPPoERouteRule%dDstType",i);
				strcpy(ruleDstType,nvram_safe_get(nvram_name));
				if(!strcmp(ruleType,"src"))
				{
					if(strstr(ruleData,"/"))
					{
						p=strtok(ruleData,"/");
						strcpy(src_addr,p);
						p=strtok(NULL,"/");
						strcpy(netmask,netmask_ipaddr(atoi(p)));
						src_ip[0] = strtok(src_addr,".");
            src_ip[1] = strtok(NULL,".");
            src_ip[2] = strtok(NULL,".");
            src_ip[3] = strtok(NULL,".");
            netmask_ip[0] = strtok(netmask,".");
            netmask_ip[1] = strtok(NULL,".");
            netmask_ip[2] = strtok(NULL,".");
            netmask_ip[3] = strtok(NULL,".");
            udpaddr_ip[0] = strtok(inet_ntoa(udpaddr->in.sin_addr),".");
            udpaddr_ip[1] = strtok(NULL,".");
            udpaddr_ip[2] = strtok(NULL,".");
            udpaddr_ip[3] = strtok(NULL,".");
            if( ((atoi(udpaddr_ip[0])&atoi(netmask_ip[0]))==(atoi(src_ip[0])&atoi(netmask_ip[0]))) && ((atoi(udpaddr_ip[1])&atoi(netmask_ip[1]))==(atoi(src_ip[1])&atoi(netmask_ip[1]))) && ((atoi(udpaddr_ip[2])&atoi(netmask_ip[2]))==(atoi(src_ip[2])&atoi(netmask_ip[2]))) && ((atoi(udpaddr_ip[3])&atoi(netmask_ip[3]))==(atoi(src_ip[3])&atoi(netmask_ip[3]))) )//source ip is in the ruleData ip range.
            {
            	memset(nvram_name,0,sizeof(nvram_name));
							sprintf(nvram_name,"PPPoERouteRule%dName",i);
					    strcpy(ruleName, nvram_safe_get(nvram_name));
					    if(strcmp(src_ip_cache,inet_ntoa(udpaddr->in.sin_addr))==0)
					    	src_ip_match = 1;
					    break;
					  }
					}
					else
					{
						if(!strcmp(ruleData,inet_ntoa(udpaddr->in.sin_addr)))//source ip is same as ruleData
						{
							memset(nvram_name,0,sizeof(nvram_name));
							sprintf(nvram_name,"PPPoERouteRule%dName",i);
					    strcpy(ruleName, nvram_safe_get(nvram_name));
					    if(strcmp(src_ip_cache,inet_ntoa(udpaddr->in.sin_addr))==0)
					    	src_ip_match = 1;
					    break;
						}
					}
				}
				else if(!strcmp(ruleDstType,"name"))
				{
					if(ruleData[0]=='*' && ruleData[1]=='.')
					{
						if(p = strcasestr(daemon->namebuff,&ruleData[2]))
						{
							if(strlen(p) == strlen(&ruleData[2]))
						{
							memset(nvram_name,0,sizeof(nvram_name));
							sprintf(nvram_name,"PPPoERouteRule%dName",i);
					    strcpy(ruleName, nvram_safe_get(nvram_name));
					    break;
						}
					}
					}
					else
					{
						if(!strcasecmp(daemon->namebuff,ruleData))
						{
							memset(nvram_name,0,sizeof(nvram_name));
							sprintf(nvram_name,"PPPoERouteRule%dName",i);
					    strcpy(ruleName, nvram_safe_get(nvram_name));
					    break;
						}
					}
				}
			}
			//printf("src_ip_match=%d*************\n",src_ip_match);
			//printf("POSTROUTING_MPPPoE_DNS_flag=%d*************\n",POSTROUTING_MPPPoE_DNS_flag);
			if(src_ip_match == 0)
			{
				memset(src_ip_cache,0,sizeof(src_ip_cache));
			}
			if( (src_ip_match == 0) && (POSTROUTING_MPPPoE_DNS_flag == 1) )
			{
				system("iptables -t mangle -F POSTROUTING_MPPPoE_DNS");
				system("iptables -t nat -F POSTROUTING_MPPPoE_DNS");
				POSTROUTING_MPPPoE_DNS_flag = 0;
			}
			//printf("ruleName=%s********************\n",ruleName);
			if(strcmp(ruleName,""))//Use the PPPoE session of PPPoERouteRuleName
			{
				for(i=1;i<=5;i++)
				{
					memset(nvram_name, 0 ,sizeof(nvram_name));
					sprintf(nvram_name, "PPPoE%dName",i);
					if(!strcmp(ruleName,nvram_safe_get(nvram_name)))
					{
	          /*++++ Set the correct routing to avoid priority issue.++++*/
	          if(!strcmp(ruleType,"src") && (src_ip_match == 0))
	          {
	          	//printf("set iptables**********************\n");
	          	memset(src_ip_cache,0,sizeof(src_ip_cache));
	          	sprintf(src_ip_cache,inet_ntoa(udpaddr->in.sin_addr));
		          memset(cmd, 0 ,sizeof(cmd));
		          sprintf(cmd,"/bin/iptables -t mangle -I POSTROUTING_MPPPoE_DNS -p udp --dport 53 -j ACCEPT");
		          system(cmd);
		          memset(cmd, 0 ,sizeof(cmd));
		          sprintf(cmd,"/bin/iptables -t mangle -I POSTROUTING_MPPPoE_DNS -p udp --dport 53 -j ROUTE --oif ppp%d --continue", i-1 );
		          system(cmd);
							memset(nvram_name, 0 ,sizeof(nvram_name));				
					    sprintf(nvram_name, "PPPoE%dIP",i);
					    memset(cmd, 0 ,sizeof(cmd));
					    if(!strcmp(nvram_safe_get(nvram_name),""))
						  	sprintf(cmd,"/bin/iptables -t nat -I POSTROUTING_MPPPoE_DNS -p udp --dport 53 -j SNAT --to-source 10.65.65.65");
					    else
						    sprintf(cmd,"/bin/iptables -t nat -I POSTROUTING_MPPPoE_DNS -p udp --dport 53 -j SNAT --to-source %s", nvram_safe_get(nvram_name));
					    system(cmd);
				      memset(PPPoEIP_cache,0,sizeof(PPPoEIP_cache));
				      sprintf(PPPoEIP_cache,nvram_safe_get(nvram_name));
				      POSTROUTING_MPPPoE_DNS_flag = 1;
				    }
	          else if(!strcmp(ruleType,"src") && (src_ip_match == 1))
				    {
				    	memset(nvram_name, 0 ,sizeof(nvram_name));				
				      sprintf(nvram_name, "PPPoE%dIP",i);
				      if(strcmp(PPPoEIP_cache,nvram_safe_get(nvram_name)))//clear pre setting and reset POSTROUTING_MPPPoE_DNS
				      {
				      	//printf("clear pre setting**************\n");
				      	system("iptables -t nat -F POSTROUTING_MPPPoE_DNS");
				      	memset(cmd, 0 ,sizeof(cmd));
				      	if(!strcmp(nvram_safe_get(nvram_name),""))
				      		sprintf(cmd,"/bin/iptables -t nat -I POSTROUTING_MPPPoE_DNS -p udp --dport 53 -j SNAT --to-source 10.65.65.65");
				      	else
				      		sprintf(cmd,"/bin/iptables -t nat -I POSTROUTING_MPPPoE_DNS -p udp --dport 53 -j SNAT --to-source %s", nvram_safe_get(nvram_name));
				        system(cmd);
				        memset(PPPoEIP_cache,0,sizeof(PPPoEIP_cache));
				        sprintf(PPPoEIP_cache,nvram_safe_get(nvram_name));
				        POSTROUTING_MPPPoE_DNS_flag = 1;
				      }
				    }
				    /*--- Set the correct routing to avoid priority issue.----*/
				    
						memset(PPPoEMode, 0 ,sizeof(PPPoEMode));
						memset(PPPoEState, 0 ,sizeof(PPPoEState));
						memset(nvram_name, 0 ,sizeof(nvram_name));
					  sprintf(nvram_name, "PPPoE%dMode",i);
					  strcpy(PPPoEMode,nvram_safe_get(nvram_name));
					  memset(nvram_name, 0 ,sizeof(nvram_name));
					  sprintf(nvram_name, "PPPoE%dState",i);
					  strcpy(PPPoEState,nvram_safe_get(nvram_name));
					  memset(nvram_name, 0 ,sizeof(nvram_name));
						sprintf(nvram_name, "PPPoE%dDNS1",i);
						memset(nvram_name2, 0 ,sizeof(nvram_name2));
						sprintf(nvram_name2, "PPPoE%dDNS2",i);
						while(start)
						{
							//find the dns of the pppoe session
							if(i == default_pppoe)
							{
								if(!strcmp(inet_ntoa(start->addr.in.sin_addr),nvram_safe_get("InternetDNS1")) || !strcmp(inet_ntoa(start->addr.in.sin_addr),nvram_safe_get("InternetDNS2")) || !strcmp(inet_ntoa(start->addr.in.sin_addr),nvram_safe_get(nvram_name)) || !strcmp(inet_ntoa(start->addr.in.sin_addr),nvram_safe_get(nvram_name2)))
								{
									if(start->next)//If the next DNS server is not available, set srv_fail_count = server_count to stop dns query.
									{
										if(!strcmp(inet_ntoa(start->next->addr.in.sin_addr),nvram_safe_get("InternetDNS1")) || !strcmp(inet_ntoa(start->next->addr.in.sin_addr),nvram_safe_get("InternetDNS2")) || !strcmp(inet_ntoa(start->next->addr.in.sin_addr),nvram_safe_get(nvram_name)) || !strcmp(inet_ntoa(start->next->addr.in.sin_addr),nvram_safe_get(nvram_name2)))
								  break;
										else
											forward->srv_fail_count = daemon->server_count;
									}
								  break;
							}
							}
							else if(!strcmp(inet_ntoa(start->addr.in.sin_addr),nvram_safe_get(nvram_name)) || !strcmp(inet_ntoa(start->addr.in.sin_addr),nvram_safe_get(nvram_name2)))
							{
								if(start->next)//If the next DNS server is not available, set srv_fail_count = server_count to stop dns query.
								{
									if(!strcmp(inet_ntoa(start->next->addr.in.sin_addr),nvram_safe_get(nvram_name)) || !strcmp(inet_ntoa(start->next->addr.in.sin_addr),nvram_safe_get(nvram_name2)))
								break;
									else
										forward->srv_fail_count = daemon->server_count;
								}
								break;
							}
							if(!strcmp(PPPoEMode,"demand") && !strcmp(PPPoEState,"7"))//If the status is on demand and idle, trigger it.
							{
								if(!strcmp(inet_ntoa(start->addr.in.sin_addr),"208.67.222.222") || !strcmp(inet_ntoa(start->addr.in.sin_addr),"4.2.2.1"))
								  break;
								else if(!start->next)
									break;
								else
								  start = start->next;
							}
							else
								start = start->next;
						}
						break;
					}
				}
			}
			else//use default session dns
			{
	      memset(PPPoEMode, 0 ,sizeof(PPPoEMode));
			  memset(PPPoEState, 0 ,sizeof(PPPoEState));
			  memset(nvram_name, 0 ,sizeof(nvram_name));
				sprintf(nvram_name, "PPPoE%dMode",default_pppoe);
				strcpy(PPPoEMode,nvram_safe_get(nvram_name));
				memset(nvram_name, 0 ,sizeof(nvram_name));
				sprintf(nvram_name, "PPPoE%dState",default_pppoe);
				strcpy(PPPoEState,nvram_safe_get(nvram_name));
				memset(nvram_name, 0 ,sizeof(nvram_name));
				sprintf(nvram_name, "PPPoE%dDNS1",default_pppoe);
				memset(nvram_name2, 0 ,sizeof(nvram_name2));
				sprintf(nvram_name2, "PPPoE%dDNS2",default_pppoe);
				if(!strcmp(PPPoEState,"2") || !strcmp(PPPoEState,"7"))//2: on line 7:idle
				{
					while(start)
					{
						//find the dns of the pppoe session
						if(!strcmp(inet_ntoa(start->addr.in.sin_addr),nvram_safe_get("InternetDNS1")) || !strcmp(inet_ntoa(start->addr.in.sin_addr),nvram_safe_get("InternetDNS2")) || !strcmp(inet_ntoa(start->addr.in.sin_addr),nvram_safe_get(nvram_name)) || !strcmp(inet_ntoa(start->addr.in.sin_addr),nvram_safe_get(nvram_name2))
							 || !strcmp(inet_ntoa(start->addr.in.sin_addr),"198.153.192.22") || !strcmp(inet_ntoa(start->addr.in.sin_addr),"198.153.194.22") || !strcmp(inet_ntoa(start->addr.in.sin_addr),"198.153.192.32") || !strcmp(inet_ntoa(start->addr.in.sin_addr),"198.153.194.32")
							 || !strcmp(inet_ntoa(start->addr.in.sin_addr),"198.153.192.42") || !strcmp(inet_ntoa(start->addr.in.sin_addr),"198.153.194.42"))
						{
							if(start->next)//If the next DNS server is not available, set srv_fail_count = server_count to stop dns query.
							{
								if(!strcmp(inet_ntoa(start->next->addr.in.sin_addr),nvram_safe_get("InternetDNS1")) || !strcmp(inet_ntoa(start->next->addr.in.sin_addr),nvram_safe_get("InternetDNS2")) || !strcmp(inet_ntoa(start->next->addr.in.sin_addr),nvram_safe_get(nvram_name)) || !strcmp(inet_ntoa(start->next->addr.in.sin_addr),nvram_safe_get(nvram_name2))
							 		|| !strcmp(inet_ntoa(start->next->addr.in.sin_addr),"198.153.192.22") || !strcmp(inet_ntoa(start->next->addr.in.sin_addr),"198.153.194.22") || !strcmp(inet_ntoa(start->next->addr.in.sin_addr),"198.153.192.32") || !strcmp(inet_ntoa(start->next->addr.in.sin_addr),"198.153.194.32")
							 		|| !strcmp(inet_ntoa(start->next->addr.in.sin_addr),"198.153.192.42") || !strcmp(inet_ntoa(start->next->addr.in.sin_addr),"198.153.194.42"))
							 	{
							 		break;
							 	}
							 	else
							 	{
									forward->srv_fail_count = daemon->server_count;
								}
							}
							break;
						}
						else if(!strcmp(PPPoEMode,"demand") && !strcmp(PPPoEState,"7"))//If the status is on demand and idle, trigger it.
						{
							if(!strcmp(inet_ntoa(start->addr.in.sin_addr),"208.67.222.222") || !strcmp(inet_ntoa(start->addr.in.sin_addr),"4.2.2.1"))
								break;
							else if(!start->next)
								break;
							else
							  start = start->next;
						}
						else
							start = start->next;
					}
			  }
			}
			if(!start)
				break;
	  }
	  if (type == (start->flags & SERV_TYPE) &&
	      (type != SERV_HAS_DOMAIN || hostname_isequal(domain, start->domain)) &&
	      !(start->flags & SERV_LITERAL_ADDRESS))
	    {
		
			int fd;

	      /* find server socket to use, may need to get random one. */
			if (start->sfd)		 
			{
				fd = start->sfd->fd;
			}
			else 
			{
#ifdef HAVE_IPV6
				if (start->addr.sa.sa_family == AF_INET6)
				{
					if (!forward->rfd6 &&
					!(forward->rfd6 = allocate_rfd(AF_INET6, daemon)))
						break;
					fd = forward->rfd6->fd;
				}
				else
#endif
				{					
					if (!forward->rfd4 && !(forward->rfd4 = allocate_rfd(AF_INET, daemon)))
						break;
					fd = forward->rfd4->fd;
				}
			}

	    	//printf("DNS address %s******************\n", inet_ntoa(start->addr.in.sin_addr));
	      //syslog(LOG_DEBUG, "DNS address %s", inet_ntoa(start->addr.in.sin_addr));	//Cash
//	      if(send_dns_request(daemon->namebuff, inet_ntoa(start->addr.in.sin_addr)) == 1) {
	      /*if (sendto(start->sfd->fd, (char *)header, plen, 0,
			 &start->addr.sa,
			 sa_len(&start->addr)) == -1)*/
		 if (sendto(fd, (char *)header, plen, 0,
			 &start->addr.sa,
			 sa_len(&start->addr)) == -1)	 
		{
		  if (retry_send())
		    continue;
		}
	      else
		{
		  if (!gotname)
		    strcpy(daemon->namebuff, "query");
		  if (start->addr.sa.sa_family == AF_INET)
		    log_query(F_SERVER | F_IPV4 | F_FORWARD, daemon->namebuff, 
			      (struct all_addr *)&start->addr.in.sin_addr, 0,
			      NULL, 0); 
#ifdef HAVE_IPV6
		  else
		    log_query(F_SERVER | F_IPV6 | F_FORWARD, daemon->namebuff, 
			      (struct all_addr *)&start->addr.in6.sin6_addr, 0,
			      NULL, 0);
#endif 
//mppp+++
			strcpy(query_name, daemon->namebuff);
//mppp---
		  forwarded = 1;
		  forward->sentto = start;
		  if (!forward->forwardall) 
		    break;
		  forward->forwardall++;
		}
//	    }	// end of cash	
	    } 
	  
	  if (!(start = start->next))
	  {
	  	forward->srv_fail_count = daemon->server_count;//If the next DNS server is not available, set srv_fail_count = server_count to stop dns query.
 	    start = daemon->servers;
 	  }
	  
	  if (start == firstsentto)
	    break;
	}
      if (forwarded)
      {
      	if(start)
      	{
      		if(!start->next)//If the next DNS server is not available, set srv_fail_count = server_count to stop dns query.
      		{
      			forward->srv_fail_count = daemon->server_count;
      		}
      	}
	  return;
      }
      /* could not send on, prepare to return */ 
      header->id = htons(forward->orig_id);
      forward->new_id = 0; /* cancel */
    }	 
  /* could not send on, return empty answer or address if known for whole domain */
  plen = setup_reply(header, (unsigned int)plen, addrp, flags, daemon->local_ttl);
  send_from(udpfd, daemon->options & OPT_NOWILD, (char *)header, plen, udpaddr, dst_addr, dst_iface);
  return;
}

static int process_reply(struct daemon *daemon, HEADER *header, time_t now, 
			 unsigned int query_crc, struct server *server, unsigned int n)
{
  unsigned char *pheader, *sizep;
  unsigned int plen, munged = 0;
  char lan_addr[16] = {0};
  char Gateway[16] = {0};
  char *lan_ip[4];
  char *Gateway_ip[4];

	//printf("[DNSMASQ] process_reply()\n");
   
  /* If upstream is advertising a larger UDP packet size
	 than we allow, trim it so that we don't get overlarge
	 requests for the client. */
	 //Gemtek add for dns reply private ip issue. If the replay ip is private ip, replay lan ip.
  strncpy(lan_addr, (char *)nvram_get("LanIPAddr"), sizeof(lan_addr));
  lan_ip[0] = strtok(lan_addr,".");
  lan_ip[1] = strtok(NULL,".");
  lan_ip[2] = strtok(NULL,".");
  lan_ip[3] = strtok(NULL,".");
  if(!strcmp(nvram_safe_get("WanIPAssignment"),"3"))//static
  	strncpy(Gateway, (char *)nvram_safe_get("InternetDefaultGateway"), sizeof(Gateway));
  else
  	strncpy(Gateway, (char *)nvram_safe_get("WanCurrentGateway"), sizeof(Gateway));
  if(strcmp(Gateway,""))
  {
    Gateway_ip[0] = strtok(Gateway,".");
    Gateway_ip[1] = strtok(NULL,".");
    Gateway_ip[2] = strtok(NULL,".");
    Gateway_ip[3] = strtok(NULL,".");
	  if(daemon->packet[6]==0x00 && daemon->packet[7]==0x01)//has answer
	  {
	  	if(daemon->packet[n-6]==0x00 && daemon->packet[n-5]==0x04)//has IPv4 address
	  	{
	  		//If the reply ip is the same as gateway, redirect to detection page.
	      if( ((daemon->packet[n-4]&0xff) == atoi(Gateway_ip[0])) && ((daemon->packet[n-3]&0xff) == atoi(Gateway_ip[1])) 
	      	  && ((daemon->packet[n-2]&0xff) == atoi(Gateway_ip[2])) && ((daemon->packet[n-1]&0xff) == atoi(Gateway_ip[3])) )
	      {
	      	if( ((daemon->packet[n-4]&0xff) == 192) && ((daemon->packet[n-3]&0xff) == 168) )//private ip
		      {
		      	daemon->packet[n-4] = atoi(lan_ip[0]);
		      	daemon->packet[n-3] = atoi(lan_ip[1]);
		      	daemon->packet[n-2] = atoi(lan_ip[2]);
		      	daemon->packet[n-1] = atoi(lan_ip[3]);
		      	nvram_set("DNS_Redirect","1");
		      }
		      else if( ((daemon->packet[n-4]&0xff) == 172) && ( ((daemon->packet[n-3]&0xff) >= 16) && ((daemon->packet[n-3]&0xff) <= 31) ) )//private ip
		      {
	      	daemon->packet[n-4] = atoi(lan_ip[0]);
	      	daemon->packet[n-3] = atoi(lan_ip[1]);
	      	daemon->packet[n-2] = atoi(lan_ip[2]);
	      	daemon->packet[n-1] = atoi(lan_ip[3]);
	      	nvram_set("DNS_Redirect","1");
	      }
		      else if(((daemon->packet[n-4]&0xff) == 10))//private ip
		      {
		      	daemon->packet[n-4] = atoi(lan_ip[0]);
		      	daemon->packet[n-3] = atoi(lan_ip[1]);
		      	daemon->packet[n-2] = atoi(lan_ip[2]);
		      	daemon->packet[n-1] = atoi(lan_ip[3]);
		      	nvram_set("DNS_Redirect","1");
		      }
	      }
  	  }
    }
  }

  if ((pheader = find_pseudoheader(header, n, &plen, &sizep)))
    {
      unsigned short udpsz;
      unsigned char *psave = sizep;
      
      GETSHORT(udpsz, sizep);
      if (udpsz > daemon->edns_pktsz)
	PUTSHORT(daemon->edns_pktsz, psave);
    }

  if (header->opcode != QUERY || (header->rcode != NOERROR && header->rcode != NXDOMAIN))
    return n;
//mppp+++
	strcpy(dns_server, inet_ntoa(server->addr.in.sin_addr));
//mppp---
	
  /* Complain loudly if the upstream server is non-recursive. */
  if (!header->ra && header->rcode == NOERROR && ntohs(header->ancount) == 0 &&
      server && !(server->flags & SERV_WARNED_RECURSIVE))
    {
      char addrbuff[ADDRSTRLEN];
#ifdef HAVE_IPV6
      if (server->addr.sa.sa_family == AF_INET)
	inet_ntop(AF_INET, &server->addr.in.sin_addr, addrbuff, ADDRSTRLEN);
      else if (server->addr.sa.sa_family == AF_INET6)
	inet_ntop(AF_INET6, &server->addr.in6.sin6_addr, addrbuff, ADDRSTRLEN);
#else
      strcpy(addrbuff, inet_ntoa(server->addr.in.sin_addr));
#endif
      syslog(LOG_WARNING, "nameserver %s refused to do a recursive query", addrbuff);
      if (!(daemon->options & OPT_LOG))
	server->flags |= SERV_WARNED_RECURSIVE;
    }  
    
  if (daemon->bogus_addr && header->rcode != NXDOMAIN &&
      check_for_bogus_wildcard(header, n, daemon->namebuff, daemon->bogus_addr, now))
    {
      munged = 1;
      header->rcode = NXDOMAIN;
      header->aa = 0;
    }
  else 
    {
      if (header->rcode == NXDOMAIN && 
	  extract_request(header, n, daemon->namebuff, NULL) &&
	  check_for_local_domain(daemon->namebuff, now, daemon))
	{
	  /* if we forwarded a query for a locally known name (because it was for 
	     an unknown type) and the answer is NXDOMAIN, convert that to NODATA,
	     since we know that the domain exists, even if upstream doesn't */
	  munged = 1;
	  header->aa = 1;
	  header->rcode = NOERROR;
	}
  
      /* If the crc of the question section doesn't match the crc we sent, then
	 someone might be attempting to insert bogus values into the cache by 
	 sending replies containing questions and bogus answers. */
      if (query_crc == questions_crc(header, n, daemon->namebuff)){
	extract_addresses(header, n, daemon->namebuff, now, daemon);
      }
    }
  
  /* do this after extract_addresses. Ensure NODATA reply and remove
     nameserver info. */
  
  if (munged)
    {
      header->ancount = htons(0);
      header->nscount = htons(0);
      header->arcount = htons(0);
    }
  
  /* the bogus-nxdomain stuff, doctor and NXDOMAIN->NODATA munging can all elide
     sections of the packet. Find the new length here and put back pseudoheader
     if it was removed. */
  return resize_packet(header, n, pheader, plen);
}

/* sets new last_server */
void reply_query(struct serverfd *sfd, struct daemon *daemon, time_t now)
{
  /* packet from peer server, extract data for cache, and send to
     original requester */
  struct frec *forward;
  HEADER *header;
  union mysockaddr serveraddr;
  socklen_t addrlen = sizeof(serveraddr);
  int n = recvfrom(sfd->fd, daemon->packet, daemon->edns_pktsz, 0, &serveraddr.sa, &addrlen);
  
	//printf("[DNSMASQ] reply_query() server_count=%d\n", daemon->server_count);
  /* Determine the address of the server replying  so that we can mark that as good */
  serveraddr.sa.sa_family = sfd->source_addr.sa.sa_family;
#ifdef HAVE_IPV6
  if (serveraddr.sa.sa_family == AF_INET6)
    serveraddr.in6.sin6_flowinfo = htonl(0);
#endif
  
  header = (HEADER *)daemon->packet;
  forward = lookup_frec(ntohs(header->id));
  
  if (n >= (int)sizeof(HEADER) && header->qr && forward)
    {
       struct server *server = forward->sentto;

       if ((forward->sentto->flags & SERV_TYPE) == 0)
	 {
	   if (header->rcode == SERVFAIL || header->rcode == REFUSED)
	     server = NULL;
	   else
	    {
	      /* find good server by address if possible, otherwise assume the last one we sent to */ 
	      struct server *last_server;
	      for (last_server = daemon->servers; last_server; last_server = last_server->next)
		if (!(last_server->flags & (SERV_LITERAL_ADDRESS | SERV_HAS_DOMAIN | SERV_FOR_NODOTS | SERV_NO_ADDR)) &&
		    sockaddr_isequal(&last_server->addr, &serveraddr))
		  {
		    server = last_server;
		    break;
		  }		  
	    } 
	   daemon->last_server = server;
	 }
      forward->reply_count++;
		//printf("[DNSMASQ] rcode = %d, ancount = %d\n", header->rcode, header->ancount);
	//syslog(LOG_DEBUG ,"[DNSMASQ] rcode = %d\n", header->rcode);
	//#if 0 ////GTK modify. Forward reply always. Avoid waiting time is too long.
	//If rcode is 1~15, ask next DNS server.
		if( (header->rcode >= 1 && header->rcode <= 15))// || header->ancount == 0 ) // Ben, filtering server failure reply
  {						      //Perry 20080602 add answer count check, in case rcode=0 but ancount=0
  	#if 0
	  if(forward->srv_fail_count == 0)
		  forward->rcode = header->rcode;

	// rcode priority 3 > 2 > 1 > 5 > 4
	if(header->rcode == 3)
		forward->rcode = 3;
	else if(header->rcode == 2 && forward->rcode != 3)
		forward->rcode = 2;
	else if(header->rcode == 1 && forward->rcode != 3 && forward->rcode != 2 )
		forward->rcode = 1;
	else if(header->rcode == 5 && forward->rcode != 3 && forward->rcode != 2 && forward->rcode != 1)
		forward->rcode = 5;
	else if(header->rcode == 4 && forward->rcode != 3 && forward->rcode != 2 && forward->rcode != 1 && forward->rcode != 5)
		forward->rcode = 4;
	#endif
        forward->srv_fail_count++;
	//printf("[DNSMASQ] DNS_id:%d newid:%d reply:%d server failure:%d\n", forward->orig_id, forward->new_id, forward->reply_count, forward->srv_fail_count);
	//syslog(LOG_DEBUG, "[DNSMASQ] DNS_id:%d newid:%d reply:%d server failure:%d\n", forward->orig_id, forward->new_id, forward->reply_count, forward->srv_fail_count);
	// if not last reply, "server failure" reply must not processed.
			if (forward->srv_fail_count < daemon->server_count) {
		return;
			}

	#if 0
	// if all replies are "server failure", then process_reply.
	if(forward->srv_fail_count != forward->reply_count)
		goto skip_reply_process;
	header->rcode =  forward->rcode;
  #endif
      }
  //#endif

      if ((n = process_reply(daemon, header, now, forward->crc, server, (unsigned int)n)))
	{
	  header->id = htons(forward->orig_id);
	  header->ra = 1; /* recursion if available */
	  send_from(forward->fd, daemon->options & OPT_NOWILD, daemon->packet, n, 
		    &forward->source, &forward->dest, forward->iface);
	}

skip_reply_process:
      /* If the answer is an error, keep the forward record in place in case
	 we get a good reply from another server. Kill it when we've
	 had replies from all to avoid filling the forwarding table when
	 everything is broken */
		//if (forward->forwardall == 0 || --forward->forwardall == 1 || 
		if (header->rcode == 0 || forward->srv_fail_count >= forward->reply_count) //Perry 20080602 add answer count check, in case rcode=0 but ancount=0
	forward->new_id = 0; /* cancel */
    }
}

void reply_query_for_random_port(struct daemon *daemon, int fd, int family, time_t now)
{
  /* packet from peer server, extract data for cache, and send to
     original requester */
  struct frec *forward;
  HEADER *header;
  union mysockaddr serveraddr;
  socklen_t addrlen = sizeof(serveraddr);
  int n = recvfrom(fd, daemon->packet, daemon->edns_pktsz, 0, &serveraddr.sa, &addrlen);
  struct server *server;
	//printf("[DNSMASQ] reply_query() server_count=%d\n", daemon->server_count);
  /* Determine the address of the server replying  so that we can mark that as good */
  serveraddr.sa.sa_family = family;
#ifdef HAVE_IPV6
  if (serveraddr.sa.sa_family == AF_INET6)
    serveraddr.in6.sin6_flowinfo = htonl(0);
#endif
  
   /* spoof check: answer must come from known server, */
  for (server = daemon->servers; server; server = server->next)
    if (!(server->flags & (SERV_LITERAL_ADDRESS | SERV_NO_ADDR)) &&
	sockaddr_isequal(&server->addr, &serveraddr))
      break;
  
  header = (HEADER *)daemon->packet;
  forward = lookup_frec(ntohs(header->id));
  
  if (!server ||
      n < (int)sizeof(HEADER) || !header->qr ||
      !(forward = lookup_frec(ntohs(header->id))))
    return;
    {
		server = forward->sentto;
       
       if ((forward->sentto->flags & SERV_TYPE) == 0)
	 {
	   if (header->rcode == SERVFAIL || header->rcode == REFUSED)
	     server = NULL;
	   else
	    {
	      /* find good server by address if possible, otherwise assume the last one we sent to */ 
	      struct server *last_server;
	      for (last_server = daemon->servers; last_server; last_server = last_server->next)
		if (!(last_server->flags & (SERV_LITERAL_ADDRESS | SERV_HAS_DOMAIN | SERV_FOR_NODOTS | SERV_NO_ADDR)) &&
		    sockaddr_isequal(&last_server->addr, &serveraddr))
		  {
		    server = last_server;
		    break;
		  }
	    } 
	   daemon->last_server = server;
	 }
      
      forward->reply_count++;
		//printf("[DNSMASQ] rcode = %d, ancount = %d\n", header->rcode, header->ancount);
	//syslog(LOG_DEBUG ,"[DNSMASQ] rcode = %d\n", header->rcode);
	//#if 0 ////GTK modify. Forward reply always. Avoid waiting time is too long.
	//If rcode is 1~15, ask next DNS server.
		if( (header->rcode >= 1 && header->rcode <= 15))// || header->ancount == 0 ) // Ben, filtering server failure reply
  {						      //Perry 20080602 add answer count check, in case rcode=0 but ancount=0
  #if 0
	  if(forward->srv_fail_count == 0)
		  forward->rcode = header->rcode;

	// rcode priority 3 > 2 > 1 > 5 > 4
	if(header->rcode == 3)
		forward->rcode = 3;
	else if(header->rcode == 2 && forward->rcode != 3)
		forward->rcode = 2;
	else if(header->rcode == 1 && forward->rcode != 3 && forward->rcode != 2 )
		forward->rcode = 1;
	else if(header->rcode == 5 && forward->rcode != 3 && forward->rcode != 2 && forward->rcode != 1)
		forward->rcode = 5;
	else if(header->rcode == 4 && forward->rcode != 3 && forward->rcode != 2 && forward->rcode != 1 && forward->rcode != 5)
		forward->rcode = 4;
	#endif
        forward->srv_fail_count++;
	//printf("[DNSMASQ] DNS_id:%d newid:%d reply:%d server failure:%d\n", forward->orig_id, forward->new_id, forward->reply_count, forward->srv_fail_count);
	//syslog(LOG_DEBUG, "[DNSMASQ] DNS_id:%d newid:%d reply:%d server failure:%d\n", forward->orig_id, forward->new_id, forward->reply_count, forward->srv_fail_count);
	// if not last reply, "server failure" reply must not processed.
			if (forward->srv_fail_count < daemon->server_count) {//If it has rcode and still has available DNS server, return and ask next DNS server.
		return;
			}
	#if 0
	// if all replies are "server failure", then process_reply.
	if(forward->srv_fail_count != forward->reply_count)
		goto skip_reply_process;
	header->rcode =  forward->rcode;
  #endif
      }
  //#endif

      if ((n = process_reply(daemon, header, now, forward->crc, server, (unsigned int)n)))
	{
	  header->id = htons(forward->orig_id);
	  header->ra = 1; /* recursion if available */
	  send_from(forward->fd, daemon->options & OPT_NOWILD, daemon->packet, n, 
		    &forward->source, &forward->dest, forward->iface);
	}

skip_reply_process:
      /* If the answer is an error, keep the forward record in place in case
	 we get a good reply from another server. Kill it when we've
	 had replies from all to avoid filling the forwarding table when
	 everything is broken */
		//if (forward->forwardall == 0 || --forward->forwardall == 1 || 
		if (header->rcode == 0 || forward->srv_fail_count >= forward->reply_count) //Perry 20080602 add answer count check, in case rcode=0 but ancount=0
	free_frec(forward); /* cancel */
    }
}

/* Cash 2006-12-22*/
int match_source_ip(char *ip) {
	char dnsmasq_src_ip1[20];
	char dnsmasq_src_ip2[20];
	char dnsmasq_src_ip3[20];

	memset(dnsmasq_src_ip1, '\0', sizeof(dnsmasq_src_ip1));
	memset(dnsmasq_src_ip2, '\0', sizeof(dnsmasq_src_ip2));
	memset(dnsmasq_src_ip3, '\0', sizeof(dnsmasq_src_ip3));
	
	strcpy(dnsmasq_src_ip1, nvram_safe_get("dnsmasq_src_ip1"));
	strcpy(dnsmasq_src_ip2, nvram_safe_get("dnsmasq_src_ip2"));
	strcpy(dnsmasq_src_ip3, nvram_safe_get("dnsmasq_src_ip3"));	
	
	if(!strcmp(ip, dnsmasq_src_ip1) || !strcmp(ip, dnsmasq_src_ip2) || !strcmp(ip, dnsmasq_src_ip3))
		return 1;
	else
		return 0;
}	

void receive_query(struct listener *listen, struct daemon *daemon, time_t now)
{
  HEADER *header = (HEADER *)daemon->packet;
  union mysockaddr source_addr;
  unsigned short type;
  struct iname *tmp;
  struct all_addr dst_addr;
  struct in_addr netmask, dst_addr_4;
  int m, n, if_index = 0;
  int PPPoENum = atoi(nvram_get("PPPoENum"));
  int i,answer_request_flag;
  char PPPoEMode[64],PPPoEState[2];
  struct iovec iov[1];
  struct msghdr msg;
  struct cmsghdr *cmptr;
  union {
    struct cmsghdr align; /* this ensures alignment */
#ifdef HAVE_IPV6
    char control6[CMSG_SPACE(sizeof(struct in6_pktinfo))];
#endif
#if defined(IP_PKTINFO)
    char control[CMSG_SPACE(sizeof(struct in_pktinfo))];
#elif defined(IP_RECVDSTADDR)
    char control[CMSG_SPACE(sizeof(struct in_addr)) +
		 CMSG_SPACE(sizeof(struct sockaddr_dl))];
#endif
  } control_u;
  
  if (listen->family == AF_INET && (daemon->options & OPT_NOWILD))
    {
      dst_addr_4 = listen->iface->addr.in.sin_addr;
      netmask = listen->iface->netmask;
    }
  else
    dst_addr_4.s_addr = 0;

  iov[0].iov_base = daemon->packet;
  iov[0].iov_len = daemon->edns_pktsz;
    
  msg.msg_control = control_u.control;
  msg.msg_controllen = sizeof(control_u);
  msg.msg_flags = 0;
  msg.msg_name = &source_addr;
  msg.msg_namelen = sizeof(source_addr);
  msg.msg_iov = iov;
  msg.msg_iovlen = 1;
  
  if ((n = recvmsg(listen->fd, &msg, 0)) == -1)
    return;
  
  if (n < (int)sizeof(HEADER) || header->qr)
    return;
  
  source_addr.sa.sa_family = listen->family;
#ifdef HAVE_IPV6
  if (listen->family == AF_INET6)
    source_addr.in6.sin6_flowinfo = htonl(0);
#endif
  
  
  // ip_matched = match_source_ip(inet_ntoa(source_addr.in.sin_addr));
//  syslog(LOG_DEBUG, "Souce IP %s Matched: %d", inet_ntoa(source_addr.in.sin_addr), ip_matched); // Cash
  
  if (!(daemon->options & OPT_NOWILD))
    {
      struct ifreq ifr;

      if (msg.msg_controllen < sizeof(struct cmsghdr))
	return;

#if defined(IP_PKTINFO)
      if (listen->family == AF_INET)
	for (cmptr = CMSG_FIRSTHDR(&msg); cmptr; cmptr = CMSG_NXTHDR(&msg, cmptr))
	  if (cmptr->cmsg_level == SOL_IP && cmptr->cmsg_type == IP_PKTINFO)
	    {
	      dst_addr_4 = dst_addr.addr.addr4 = ((struct in_pktinfo *)CMSG_DATA(cmptr))->ipi_spec_dst;
	      if_index = ((struct in_pktinfo *)CMSG_DATA(cmptr))->ipi_ifindex;
	    }
#elif defined(IP_RECVDSTADDR) && defined(IP_RECVIF)
      if (listen->family == AF_INET)
	{
	  for (cmptr = CMSG_FIRSTHDR(&msg); cmptr; cmptr = CMSG_NXTHDR(&msg, cmptr))
	    if (cmptr->cmsg_level == IPPROTO_IP && cmptr->cmsg_type == IP_RECVDSTADDR)
	      dst_addr_4 = dst_addr.addr.addr4 = *((struct in_addr *)CMSG_DATA(cmptr));
	    else if (cmptr->cmsg_level == IPPROTO_IP && cmptr->cmsg_type == IP_RECVIF)
	      if_index = ((struct sockaddr_dl *)CMSG_DATA(cmptr))->sdl_index;
	}
#endif
      
#ifdef HAVE_IPV6
      if (listen->family == AF_INET6)
	{
	  for (cmptr = CMSG_FIRSTHDR(&msg); cmptr; cmptr = CMSG_NXTHDR(&msg, cmptr))
	    if (cmptr->cmsg_level == IPV6_LEVEL && cmptr->cmsg_type == IPV6_PKTINFO)
	      {
		dst_addr.addr.addr6 = ((struct in6_pktinfo *)CMSG_DATA(cmptr))->ipi6_addr;
		if_index =((struct in6_pktinfo *)CMSG_DATA(cmptr))->ipi6_ifindex;
	      }
	}
#endif
      
      /* enforce available interface configuration */
      
      if (if_index == 0)
	return;
      
      if (daemon->if_except || daemon->if_names || (daemon->options & OPT_LOCALISE))
	{
#ifdef SIOCGIFNAME
	  ifr.ifr_ifindex = if_index;
	  if (ioctl(listen->fd, SIOCGIFNAME, &ifr) == -1)
	    return;
#else
	  if (!if_indextoname(if_index, ifr.ifr_name))
	    return;
#endif

	  if (listen->family == AF_INET &&
	      (daemon->options & OPT_LOCALISE) &&
	      ioctl(listen->fd, SIOCGIFNETMASK, &ifr) == -1)
	    return;

	  netmask = ((struct sockaddr_in *) &ifr.ifr_addr)->sin_addr;
	}

      for (tmp = daemon->if_except; tmp; tmp = tmp->next)
	if (tmp->name && (strcmp(tmp->name, ifr.ifr_name) == 0))
	  return;
      
      if (daemon->if_names || daemon->if_addrs)
	{
	  for (tmp = daemon->if_names; tmp; tmp = tmp->next)
	    if (tmp->name && (strcmp(tmp->name, ifr.ifr_name) == 0))
	      break;
	  if (!tmp)
	    for (tmp = daemon->if_addrs; tmp; tmp = tmp->next)
	      if (tmp->addr.sa.sa_family == listen->family)
		{
		  if (tmp->addr.sa.sa_family == AF_INET &&
		      tmp->addr.in.sin_addr.s_addr == dst_addr.addr.addr4.s_addr)
		    break;
#ifdef HAVE_IPV6
		  else if (tmp->addr.sa.sa_family == AF_INET6 &&
			   memcmp(&tmp->addr.in6.sin6_addr, 
				  &dst_addr.addr.addr6, 
				  sizeof(struct in6_addr)) == 0)
		    break;
#endif
		}
	  if (!tmp)
	    return; 
	}
    }
  
  if (extract_request(header, (unsigned int)n, daemon->namebuff, &type))
    {
      if (listen->family == AF_INET) 
	log_query(F_QUERY | F_IPV4 | F_FORWARD, daemon->namebuff, 
		  (struct all_addr *)&source_addr.in.sin_addr, type, NULL, 0);
#ifdef HAVE_IPV6
      else
	log_query(F_QUERY | F_IPV6 | F_FORWARD, daemon->namebuff, 
		  (struct all_addr *)&source_addr.in6.sin6_addr, type, NULL, 0);
#endif
    }
  /* Jayo 2009/10/21 : if wan is offline, redirect http request to GUI */
/*
  if(getWanConnectionStatus() || !strcmp((char *)nvram_safe_get("WanCheckPhase"), "1") || (!strcmp(nvram_safe_get("WanIPAssignment"),"2") && !strcmp((char *)nvram_safe_get("PPPoE1Mode"), "demand") && strcmp((char *)nvram_safe_get("PPPoE1State"), "6") ) )// 2 = online ; 6 = stop ; 7 = idle
*/
  nvram_set("DNS_Redirect","0");//init DNS_Redirect
  //if(getWanConnectionStatus() ||(!strcmp(nvram_safe_get("WanIPAssignment"),"2") && !strcmp((char *)nvram_safe_get("PPPoE1Mode"), "demand") && strcmp((char *)nvram_safe_get("PPPoE1State"), "6") ) )// 2 = online ; 6 = stop ; 7 = idle
  if(!strcmp(nvram_safe_get("DropDnsRequest"),"1"))//Prevent Open DNS resolver.
  	return;
  answer_request_flag = 0;
  // add bridge mode for guest port feature
  if(getWanConnectionStatus() || !strcmp((char *)nvram_get("PPPoE1State"), "2") || !strcmp((char *)nvram_get("PPPoE2State"), "2") || !strcmp((char *)nvram_get("PPPoE3State"), "2") || !strcmp((char *)nvram_get("PPPoE4State"), "2") || !strcmp((char *)nvram_get("PPPoE5State"), "2") || strcmp(nvram_get("WanMethod"),"4") || !strcmp((char *)nvram_get("RouterMode"), "0"))//WanMethod=4 means Method of acquiring IP Address is auto.
  {
  	m = answer_request (header, ((char *) header) + PACKETSZ, (unsigned int)n, daemon, 
			      dst_addr_4, netmask, now);
	  answer_request_flag = 1;
	  //if((!strcmp((char *)nvram_get("PPPoE1Mode"), "demand") && !strcmp((char *)nvram_get("PPPoE1State"), "7")) )
	  	//usleep(500);
	}
	else if(!strcmp(nvram_get("WanIPAssignment"),"2"))
	{
		for(i=PPPoENum; i>=1;i--)
		{
			memset(PPPoEMode, 0 ,sizeof(PPPoEMode));
			memset(PPPoEState, 0 ,sizeof(PPPoEState));
			sprintf(PPPoEMode,"PPPoE%dMode",i);
			sprintf(PPPoEState,"PPPoE%dState",i);
			if(!strcmp((char *)nvram_get(PPPoEMode), "demand") && strcmp((char *)nvram_get(PPPoEState), "6"))// 2 = online ; 6 = stop ; 7 = idle
			{
				m = answer_request (header, ((char *) header) + PACKETSZ, (unsigned int)n, daemon, dst_addr_4, netmask, now);
			  answer_request_flag = 1;
			  break;    
			}
		}
		for(i=PPPoENum; i>=1;i--)
		{
			memset(PPPoEMode, 0 ,sizeof(PPPoEMode));
			memset(PPPoEState, 0 ,sizeof(PPPoEState));
			sprintf(PPPoEMode,"PPPoE%dMode",i);
			sprintf(PPPoEState,"PPPoE%dState",i);
			if((!strcmp((char *)nvram_get(PPPoEMode), "demand") && !strcmp((char *)nvram_get(PPPoEState), "7")) )// 2 = online ; 6 = stop ; 7 = idle
	  	{ 
	  	usleep(500);
	  	  break;
	}
		}
	}
  if(answer_request_flag == 0)
  	m = redirect_request (header, ((char *) header) + PACKETSZ, (unsigned int)n, daemon, dst_addr_4, netmask, now);
  if (m >= 1)
    send_from(listen->fd, daemon->options & OPT_NOWILD, (char *)header, m, &source_addr, &dst_addr, if_index);
  else
    forward_query(daemon, listen->fd, &source_addr, &dst_addr, if_index,
		  header, n, now);
}

static int read_write(int fd, char *packet, int size, int rw)
{
  int n, done;
  
  for (done = 0; done < size; done += n)
    {
    retry:
      if (rw)
	n = read(fd, &packet[done], (size_t)(size - done));
      else
	n = write(fd, &packet[done], (size_t)(size - done));

      if (n == 0)
	return 0;
      else if (n == -1)
	{
	  if (retry_send())
	    goto retry;
	  else
	    return 0;
	}
    }
  return 1;
}
  
/* The daemon forks before calling this: it should deal with one connection,
   blocking as neccessary, and then return. Note, need to be a bit careful
   about resources for debug mode, when the fork is suppressed: that's
   done by the caller. */
char *tcp_request(struct daemon *daemon, int confd, time_t now,
		  struct in_addr local_addr, struct in_addr netmask)
{
  int size = 0, m;
  unsigned short qtype, gotname;
  unsigned char c1, c2;
  /* Max TCP packet + slop */
  char *packet = malloc(65536 + MAXDNAME + RRFIXEDSZ);
  HEADER *header;
  struct server *last_server;

  while (1)
    {
      if (!packet ||
	  !read_write(confd, &c1, 1, 1) || !read_write(confd, &c2, 1, 1) ||
	  !(size = c1 << 8 | c2) ||
	  !read_write(confd, packet, size, 1))
       	return packet; 
  
      if (size < (int)sizeof(HEADER))
	continue;
      
      header = (HEADER *)packet;
      
      if ((gotname = extract_request(header, (unsigned int)size, daemon->namebuff, &qtype)))
	{
	  union mysockaddr peer_addr;
	  socklen_t peer_len = sizeof(union mysockaddr);
	  
	  if (getpeername(confd, (struct sockaddr *)&peer_addr, &peer_len) != -1)
	    {
	      if (peer_addr.sa.sa_family == AF_INET) 
		log_query(F_QUERY | F_IPV4 | F_FORWARD, daemon->namebuff, 
			  (struct all_addr *)&peer_addr.in.sin_addr, qtype, NULL, 0);
#ifdef HAVE_IPV6
	      else
		log_query(F_QUERY | F_IPV6 | F_FORWARD, daemon->namebuff, 
			  (struct all_addr *)&peer_addr.in6.sin6_addr, qtype, NULL, 0);
#endif
	    }
	}
      
      /* m > 0 if answered from cache */
      m = answer_request(header, ((char *) header) + 65536, (unsigned int)size, daemon, 
			 local_addr, netmask, now);
      
      if (m == 0)
	{
	  unsigned short flags = 0;
	  struct all_addr *addrp = NULL;
	  int type = 0;
	  char *domain = NULL;
	  
	  if (gotname)
	    flags = search_servers(daemon, now, &addrp, gotname, daemon->namebuff, &type, &domain);
	  
	  if (type != 0  || (daemon->options & OPT_ORDER) || !daemon->last_server)
	    last_server = daemon->servers;
	  else
	    last_server = daemon->last_server;
      
	  if (!flags && last_server)
	    {
	      struct server *firstsendto = NULL;
	      unsigned int crc = questions_crc(header, (unsigned int)size, daemon->namebuff);

	      /* Loop round available servers until we succeed in connecting to one.
	         Note that this code subtley ensures that consecutive queries on this connection
	         which can go to the same server, do so. */
	      while (1) 
		{
		  if (!firstsendto)
		    firstsendto = last_server;
		  else
		    {
		      if (!(last_server = last_server->next))
			last_server = daemon->servers;
		      
		      if (last_server == firstsendto)
			break;
		    }
	      
		  /* server for wrong domain */
		  if (type != (last_server->flags & SERV_TYPE) ||
		      (type == SERV_HAS_DOMAIN && !hostname_isequal(domain, last_server->domain)))
		    continue;
#if 0 // Gemtek: when TCP port 53 connect() timeout, dnsmasq will be blocked for around 10 minutes
		  if ((last_server->tcpfd == -1) &&
		      (last_server->tcpfd = socket(last_server->addr.sa.sa_family, SOCK_STREAM, 0)) != -1 &&
		      connect(last_server->tcpfd, &last_server->addr.sa, sa_len(&last_server->addr)) == -1)
		    {
		      close(last_server->tcpfd);
		      last_server->tcpfd = -1;
		    }
#endif
			// Gemtek: shorten TCP socket connect() timeout to a low value
			if (last_server->tcpfd == -1)
			{
				if ((last_server->tcpfd = socket(last_server->addr.sa.sa_family, SOCK_STREAM, 0)) != -1)
				{
					struct timeval timeout;
					timeout.tv_sec = 3;
					timeout.tv_usec = 0;
		  
					if (setsockopt(last_server->tcpfd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == -1)
					{
						printf("dnsmasq: setsockopt for TCP socket  return -1...\n");
					}
					if (connect(last_server->tcpfd, &last_server->addr.sa, sa_len(&last_server->addr)) == -1)
					{
						close(last_server->tcpfd);
						last_server->tcpfd = -1;
					}
				}
			}
		  
		  if (last_server->tcpfd == -1)	
		    continue;
		  
		  c1 = size >> 8;
		  c2 = size;
		  
		  if (!read_write(last_server->tcpfd, &c1, 1, 0) ||
		      !read_write(last_server->tcpfd, &c2, 1, 0) ||
		      !read_write(last_server->tcpfd, packet, size, 0) ||
		      !read_write(last_server->tcpfd, &c1, 1, 1) ||
		      !read_write(last_server->tcpfd, &c2, 1, 1))
		    {
		      close(last_server->tcpfd);
		      last_server->tcpfd = -1;
		      continue;
		    } 
	      
		  m = (c1 << 8) | c2;
		  if (!read_write(last_server->tcpfd, packet, m, 1))
		    return packet;
		  
		  if (!gotname)
		    strcpy(daemon->namebuff, "query");
		  if (last_server->addr.sa.sa_family == AF_INET)
		    log_query(F_SERVER | F_IPV4 | F_FORWARD, daemon->namebuff, 
			      (struct all_addr *)&last_server->addr.in.sin_addr, 0, NULL, 0); 
#ifdef HAVE_IPV6
		  else
		    log_query(F_SERVER | F_IPV6 | F_FORWARD, daemon->namebuff, 
			      (struct all_addr *)&last_server->addr.in6.sin6_addr, 0, NULL, 0);
#endif 
		  
		  /* There's no point in updating the cache, since this process will exit and
		     lose the information after one query. We make this call for the alias and 
		     bogus-nxdomain side-effects. */
		  m = process_reply(daemon, header, now, crc, last_server, (unsigned int)m);
		  
		  break;
		}
	    }
	  
	  /* In case of local answer or no connections made. */
	  if (m == 0)
	    m = setup_reply(header, (unsigned int)size, addrp, flags, daemon->local_ttl);
	}
      
      c1 = m>>8;
      c2 = m;
      if (!read_write(confd, &c1, 1, 0) ||
	  !read_write(confd, &c2, 1, 0) || 
	  !read_write(confd, packet, m, 0))
	return packet;
    }
}

static struct frec *get_new_frec(time_t now)
{
  struct frec *f = frec_list, *oldest = NULL;
  time_t oldtime = now;
  int count = 0;
  static time_t warntime = 0;

  while (f)
    {
      if (f->new_id == 0)
	{
	  f->time = now;
	  return f;
	}

      if (difftime(f->time, oldtime) <= 0)
	{
	  oldtime = f->time;
	  oldest = f;
	}

      count++;
      f = f->next;
    }
  
  /* can't find empty one, use oldest if there is one
     and it's older than timeout */
  if (oldest && difftime(now, oldtime)  > TIMEOUT)
    { 
      oldest->time = now;
      return oldest;
    }
  
  if (count > FTABSIZ)
    { /* limit logging rate so syslog isn't DOSed either */
      if (!warntime || difftime(now, warntime) > LOGRATE)
	{
	  warntime = now;
	  syslog(LOG_WARNING, "forwarding table overflow: check for server loops.");
	}
      return NULL;
    }

  if ((f = (struct frec *)malloc(sizeof(struct frec))))
    {
      f->next = frec_list;
      f->time = now;
      frec_list = f;
	  f->rfd4 = NULL;
#ifdef HAVE_IPV6
      f->rfd6 = NULL;
#endif
    }
  return f; /* OK if malloc fails and this is NULL */
}
 
static struct frec *lookup_frec(unsigned short id)
{
  struct frec *f;

  for(f = frec_list; f; f = f->next)
    if (f->new_id == id)
      return f;
      
  return NULL;
}

static struct frec *lookup_frec_by_sender(unsigned short id,
					  union mysockaddr *addr,
					  unsigned int crc)
{
  struct frec *f;
  
  for(f = frec_list; f; f = f->next)
    if (f->sentto && f->new_id &&
	f->orig_id == id && 
	f->crc == crc &&
	sockaddr_isequal(&f->source, addr))
      return f;
   
  return NULL;
}


/* return unique random ids between 1 and 65535 */
static unsigned short get_id(void)
{
  unsigned short ret = 0;

  while (ret == 0)
    {
      ret = rand16();
      
      /* scrap ids already in use */
      if ((ret != 0) && lookup_frec(ret))
	ret = 0;
    }

  return ret;
}
static struct randfd *allocate_rfd(int family, struct daemon * daemon)
{
  static int finger = 0;
  int i;

  /* limit the number of sockets we have open to avoid starvation of 
     (eg) TFTP. Once we have a reasonable number, randomness should be OK */

  for (i = 0; i < RANDOM_SOCKS; i++)
    if (daemon->randomsocks[i].refcount == 0 && 
	(daemon->randomsocks[i].fd = random_sock(family, daemon)) != -1)
      {
	daemon->randomsocks[i].refcount = 1;
	daemon->randomsocks[i].family = family;
	return &daemon->randomsocks[i];
      }

  /* No free ones, grab an existing one */
  for (i = 0; i < RANDOM_SOCKS; i++)
    {
      int j = (i+finger) % RANDOM_SOCKS;
      if (daemon->randomsocks[j].family == family && daemon->randomsocks[j].refcount != 0xffff)
	{
	  finger = j;
	  daemon->randomsocks[j].refcount++;
	  return &daemon->randomsocks[j];
	}
    }

  return NULL; /* doom */
}

static void free_frec(struct frec *f)
{

  if (f->rfd4 && --(f->rfd4->refcount) == 0)
    close(f->rfd4->fd);
    
  f->rfd4 = NULL;
  f->sentto = NULL;
  
#ifdef HAVE_IPV6
  if (f->rfd6 && --(f->rfd6->refcount) == 0)
    close(f->rfd6->fd);
    
  f->rfd6 = NULL;
#endif
}




