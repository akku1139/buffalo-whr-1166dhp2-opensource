#include "cgi.h"

// added by Jimmy Ma 2003.4.23
void mysigrte()
{
	{
		char msg[200];
		char bp[100];
    struct  tm             *rv_tm;
    struct  timeval         curtime;
		time_t  systime;
		static const char *months[] = {
		        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
		        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
		};
		static const char *days[] = {
		        "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"
		};

		time(&systime);
  	rv_tm = gmtime(&systime);

  	sprintf(bp,"%s, %s %2d %2d:%02d:%02d %4d",
            days[rv_tm->tm_wday], months[rv_tm->tm_mon], rv_tm->tm_mday, 
            rv_tm->tm_hour, rv_tm->tm_min, rv_tm->tm_sec,
            1900+rv_tm->tm_year);
		
		memset( msg, '\0', sizeof(msg) );
		
		sprintf( msg, "%s##%s timeout", bp, inet_ntoa(mysockaddr.sin_addr));
		Motorla_write_eventlog(2, msg);
	}
	
	memset(&mysockaddr, 0, sizeof(mysockaddr));
	if(!AuthReset)
		AuthReset = 1;
	httpdprintf("httpd : mysigrte AuthReset is %d\n", AuthReset);
}

int ClientCheckIn(struct sockaddr_in* addr)
{
	if(mysockaddr.sin_addr.s_addr == 0)
	{
		mysockaddr.sin_addr.s_addr = addr->sin_addr.s_addr;
		mysockaddr.sin_family = addr->sin_family;
		return 1;
	} else {
		if(mysockaddr.sin_addr.s_addr == addr->sin_addr.s_addr)
		{
			return 1;
		}
		else {
			return 0;
		}
	}
}

void get_ip_domain(char *start, char *start_nm, char *domain_str)
{
	char *p, *o;
	char ip1[4] = {0}, ip2[4] = {0}, ip3[4] = {0}, ip4[4] = {0};
	int  ipv1, ipv2, ipv3, ipv4;
	char nm1[4] = {0}, nm2[4] = {0}, nm3[4] = {0}, nm4[4] = {0};
	int  nmv1, nmv2, nmv3, nmv4;

	p = strstr(start, ".");
	strncpy(ip1, start, p - start);
	ipv1 = atoi(ip1);
	cgi_printf("ip1 : %s\n", ip1);
	
	o = p;
	p = strstr(p + 1, ".");
	strncpy(ip2, o + 1, p - o - 1);
	ipv2 = atoi(ip2);
	cgi_printf("ip2 : %s\n", ip2);	

	o = p;
	p = strstr(p + 1, ".");
	strncpy(ip3, o + 1, p - o - 1);
	ipv3 = atoi(ip3);
	cgi_printf("ip3 : %s\n", ip3);
	
	strncpy(ip4, p + 1, 3);
	ipv4 = atoi(ip4);
	cgi_printf("ip4 : %s\n", ip4);	

	p = strstr(start_nm, ".");
	strncpy(nm1, start_nm, p - start_nm);
	nmv1 = atoi(nm1);
	cgi_printf("nm1 : %s\n", nm1);
	
	o = p;
	p = strstr(p + 1, ".");
	strncpy(nm2, o + 1, p - o - 1);
	nmv2 = atoi(nm2);
	cgi_printf("nm2 : %s\n", nm2);
	
	o = p;
	p = strstr(p + 1, ".");
	strncpy(nm3, o + 1, p - o - 1);
	nmv3 = atoi(nm3);
	cgi_printf("nm3 : %s\n", nm3);
	
	strncpy(nm4, p + 1, 3);
	nmv4 = atoi(nm4);
	cgi_printf("nm4 : %s\n", nm4);
		
	cgi_printf("IP address is : %d.%d.%d.%d\n", ipv1, ipv2, ipv3, ipv4);
	cgi_printf("Subnet mask is : %d.%d.%d.%d\n", nmv1, nmv2, nmv3, nmv4);	
	cgi_printf("Domain is %d.%d.%d.%d\n", ipv1 & nmv1, ipv2 & nmv2, ipv3 & nmv3, ipv4 & nmv4);
	sprintf(domain_str, "%d.%d.%d.%d\n", ipv1 & nmv1, ipv2 & nmv2, ipv3 & nmv3, ipv4 & nmv4); 
}

void Motorola_CheckDomain(void)
{
	if(!strcmp(server_domain, ""))//Save IP and Subnet mask information at first time.
	{
		strncpy(server_ipaddr, nvram_get("lan_ipaddr"), 15);
		strncpy(server_netmask, nvram_get("lan_netmask"), 15);	
		nvram_set("server_ipaddr", nvram_safe_get("wan_ipaddr"));
		nvram_set("server_netmask", nvram_safe_get("wan_netmask"));				
		nvram_set("server_gateway", nvram_safe_get("wan_gateway"));					
		nvram_set("server_lan_ipaddr", nvram_safe_get("lan_ipaddr"));					
		get_ip_domain(server_ipaddr, server_netmask, server_domain);	
		//printf("Server domain : %s\n", server_domain);					
	}	
}