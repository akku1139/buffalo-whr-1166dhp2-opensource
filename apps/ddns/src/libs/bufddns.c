/* -- updatedd: bufddns.c --
 *
 * Copyright (c) 2002 Philipp Benner <philipp@philippb.tk>
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * The GNU C Library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with the GNU C Library; if not, write to the Free
 * Software Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA
 * 02111-1307 USA.
 *
 */

#if defined(__linux__)
 #define LONGOPT
 #define _GNU_SOURCE
#elif defined(__OpenBSD__) || defined(__NetBSD__) || defined(__FreeBSD__)
 #define NOLONGOPT
 #define NODPRINTF
#else
 #error Updatedd has not been tested on this operating system.
 #define NOLONGOPT
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <unistd.h>
#ifdef LONGOPT
 #include <getopt.h>
#endif
#include <sys/types.h>
#include <sys/socket.h>		// |
#include <netdb.h>
#include <netinet/in.h>		// { inet_ntoa()
#include <arpa/inet.h>		// |
#include <fcntl.h>
#include "../modules/base64encode.h"
#include "../modules/get_connection.h"
#include "../modules/error.h"
#include "../version.h"
#ifdef NODPRINTF
 #include "../modules/dprintf.c"
#endif

#include "bufddns.h"

#include "log.h"
#include "../nvram/nvram_lib.h"

#define BUFDDNSHOST	"ddnsclient.onamae.com"

#define PORT		65001

#define CACHEFILE	"/tmp/updatedd-dyndns.ip"
#define MAXDATA 	512

#define FILE_CLIENT_PUBLIC_KEY         "/usr/sbin/client.cert"
#define FILE_CLIENT_PRIVATE_KEY        "/usr/sbin/client.priv"
#define FILE_BUFFALO_SERVER_PUBLIC_KEY "/usr/sbin/server_buf.cert"

#ifdef	CONFIG_NEW_DYNAMIC_DNS_BUFFALO
#define FILE_BUFFALO_SERVER_PUBLIC_NEWKEY "/usr/sbin/server_buf_2038.cert"
#endif

#define BUF_COMMAND_SUCCESS            0

#define BUFFALO_CONNECT_DELAY          30   // (sec)
#define BUFFALO_CONNECT_RETRY          10  // (times)

static char	SSLf_localbuf [MAX_HTTPBUF];
static int	SSLf_rasize;

#define	min(a, b)	(((a) < (b))? (a) : (b))

#define bufssl_debug(args...)

struct arguments {
	char *backmx;
	char *hostnames;
	char *mx;
	char *offline;
	char *system;
	char *user;
	char *wildcard;
};

int i_syslog_bufddns = 0;

struct ip_addresses {
	struct in_addr real_ip;
	struct in_addr cached;
};

void update_bufddns();

void
bufddns_print_error(int priority, int instruction, int error_type, const char *message, ...) {

	va_list az;

	va_start(az, message);
	if(i_syslog_bufddns == 1)
	    log_error(priority, instruction, error_type, message, az);
	else
	    error_f(instruction, error_type, message, az);
	va_end(az);

	return;

}

void get_ip_bufddns(char *wanIP) {
	//strcpy(wanIP, nvram_safe_get("wan_current_ip"));
	getWANIP(wanIP);
	return;
}

void SSLf_init (void)
{
	SSLf_rasize = 0;
}

static int bufssl_verify(SSL *ssl)
{
	long verify_result;
	verify_result = SSL_get_verify_result(ssl);
	printf("bufssl_verify:result = %ld\r\n", verify_result);
	if ( verify_result == X509_V_OK ){
		return 0;
	}
	return -1;
}

int	SSLf_fgets (SSL *pSsl, char* pBuf, int iBufLen)
{
	int		rwsize, linelen, copylen;
	char*	p;

	if (SSLf_rasize <= 0 || strchr (SSLf_localbuf, '\n') == NULL) {
		// Read next data chunk
		//DDNSASSERT (SSLf_rasize >= 0);
		rwsize = SSL_read (pSsl, & SSLf_localbuf [SSLf_rasize], sizeof (SSLf_localbuf)-SSLf_rasize-1);
		SSLf_localbuf [sizeof (SSLf_localbuf)-1] = '\0';
		if (rwsize <= 0) {
			// Read fail
			return 0;
		}
		SSLf_rasize += rwsize;
		SSLf_localbuf [SSLf_rasize] = '\0';
	}
	// Test 'localbuf'
	p = strchr (SSLf_localbuf, '\n');
	if (p) {
		p ++;
		linelen = p - SSLf_localbuf;
		// Copy 1 line from 'localbuf' to 'pBuf'
		copylen = min (linelen, iBufLen-1);
		memmove (pBuf, SSLf_localbuf, copylen);
		pBuf [copylen] = '\0';

		// Shrink 'localbuf'
		memmove (SSLf_localbuf, p, SSLf_rasize-linelen+1);
		SSLf_rasize -= linelen;
		return copylen;
	}
	return 0;
}

void
bufddns(int argc, char *argv[]) {

	struct arguments args = { NULL, NULL, NULL, NULL, NULL, NULL, NULL };
	struct ip_addresses ip;
	struct error_s err_s;
	int s = 0;
	unsigned long ip_record1 = 0, ip_record2 = 0;
	char wanIP[20];
	int interval_time=86400; //86400(24 hr)
	int intervalCount=0;

	addLog(_LOGINFO, "BufDDNS service started");

	memset(wanIP, '\0', 20);
	nvram_set("DDNSStatus", "2");
	while(1)
	{

		(void)memset(&ip, 0, sizeof(ip));
		//init_error(&err_s, LOG_USER, argv[0], EMAIL);
		//if( !strcmp("0", nvram_safe_get("wan_ip_assignment")) )
		//	strcpy(wanIP, nvram_safe_get("wan_ip"));
		//else 
			get_ip_bufddns(wanIP);
				
		//printf("wanIP = %s\n", wanIP);
		
		ip_record2 = inet_addr(wanIP);
				
		if (intervalCount != interval_time)
		{
			if(ip_record1 == ip_record2)
			{
				goto last;
			}
		}
		else
		{
			intervalCount = 0;
		}

        /*
		if((s = get_connection(CHECKIPHOST, PORT)) < 0)
		{
	    	//bufddns_print_error(LOG_ERR, EXIT, STANDARD, "get_connection() failed");
			goto last;
		}
        */

		
	//	if(check_dyndns(s, &ip)) {
	//		(void)close(s);
			if((s = get_connection(BUFDDNSHOST, PORT)) < 0)
			{
		    	bufddns_print_error(LOG_ERR, EXIT, STANDARD, "get_connection() failed");
				addLog(_LOGINFO, "get_connection() failed");
				goto last;
			}

	//		addLog(_LOGINFO, "BufDDNS DDNS update...");
			update_bufddns();
			if(!strcmp("0", nvram_safe_get("DDNSStatus")))
			{
				//close(s);
		    		goto last;//bufddns_print_error(LOG_ERR, EXIT, STANDARD, "unknown server message");
				
			} else {

			//	update_cache(&ip);
				struct in_addr addr;
				addr.s_addr = ip_record2;
				char log_info[100] = {'\0'};
				memset(log_info,'\0',100);
				sprintf(log_info, "Bind Hostname %s to %s", nvram_safe_get("BufDDNS_HOST"), inet_ntoa(addr));
				addLog(_LOGINFO, log_info);

				ip_record1 = ip_record2;
			}
	//	} else 	{
	//		close(s);
	//		goto last;//bufddns_print_error(LOG_INFO, CONTINUE, STANDARD, "update is not necessary");
	//	}
		
		//(void)close(s);

last:
		sleep(10);
		sleep(10);
		sleep(10);
		sleep(10);
		sleep(10);
		sleep(10);
		//printf("Updatedd wake up!\n\r");

		intervalCount += 60; //Count interval time
	}

	addLog(_LOGINFO, "BufDDNS service stopped.");
	return;

}

static void bufssl_shutdown(SSLInfo* pSSLInfo)
{
    // Shutdown the Connection
	if (pSSLInfo->ssl) {
		SSL_shutdown (pSSLInfo->ssl);
    }
	if (pSSLInfo->sock >= 0) {
		close(pSSLInfo->sock);
	}
	if (pSSLInfo->ssl) {
		SSL_free (pSSLInfo->ssl);
	}
	if (pSSLInfo->ctx) {
		SSL_CTX_free (pSSLInfo->ctx);
	}
}

static int bufssl_connect(const char* lpszServerURL, const short iServerPort, SSLInfo* pSSLInfo, char* certpath)
{
	struct sockaddr_in	server;
	struct hostent* 	hostinfo;
	int rc;
	
	// Resolve server's IP
	hostinfo = MyGetHostByName(lpszServerURL);
	if (hostinfo == NULL) {
		//CLOG_INFO ("bufssl_connect:gethostbyname fail");
		addLog(_LOGINFO, "bufssl_connect:gethostbyname fail");
		return DDNSER_GETHOSTBYNAME;
    }
	memset ((void *)& server, 0, sizeof (server));
	server.sin_family = AF_INET;
	server.sin_addr = *(struct in_addr*)*hostinfo->h_addr_list;
	server.sin_port = htons(iServerPort);
	
	// Initialize SSL variables
	pSSLInfo->ssl = NULL;
	pSSLInfo->ctx = NULL;
	pSSLInfo->sock = (-1);

	// Initialize SSL library
	SSL_library_init ();
	SSL_load_error_strings ();

	// Initialize CTX, SSL
	pSSLInfo->ctx = SSL_CTX_new (SSLv23_client_method());
	if (pSSLInfo->ctx == NULL) {
		//CLOG_INFO ("bufssl_connect:SSL_CTX_new fail");
		addLog(_LOGINFO, "bufssl_connect:SSL_CTX_new fail");
		rc = DDNSER_SSL_CTX_NEW;
		goto errorend;
	}
	
	/* rootCA を登録 */

	//if ( ! SSL_CTX_load_verify_locations(pSSLInfo->ctx, FILE_SERVER_PUBLIC_KEY, NULL) ){
	if ( ! SSL_CTX_load_verify_locations(pSSLInfo->ctx, certpath, NULL) ){
		//CLOG_INFO ("bufssl_connect:SSL_CTX_load_verify_locations fail");
		addLog(_LOGINFO, "bufssl_connect:SSL_CTX_load_verify_locations fail");
		rc = DDNSER_SSL_CTX_NEW;
		goto errorend;
	}
	
	pSSLInfo->ssl = SSL_new (pSSLInfo->ctx);
	if (pSSLInfo->ssl == NULL) {
		//CLOG_INFO ("bufssl_connect:SSL_new fail");
		addLog(_LOGINFO, "bufssl_connect:SSL_new fail");
		rc = DDNSER_SSL_NEW;
		goto errorend;
	}

	// Create Socket
	//
	pSSLInfo->sock = socket (AF_INET, SOCK_STREAM, IPPROTO_TCP);
	if (pSSLInfo->sock < 0) {
		//CLOG_INFO ("bufssl_connect:Socket fail");
		addLog(_LOGINFO, "bufssl_connect:Socket fail");
		rc = DDNSER_SOCKET;
		goto errorend;
	}

	// SSLの公開鍵と秘密鍵の読みだし
	SSL_use_certificate_file( pSSLInfo->ssl, FILE_CLIENT_PUBLIC_KEY,  SSL_FILETYPE_PEM );
	SSL_use_PrivateKey_file ( pSSLInfo->ssl, FILE_CLIENT_PRIVATE_KEY, SSL_FILETYPE_PEM );

	// Connect to Server
	//
	/* modify 2004/12/16 inada   -- old version 
	if (connect (pSSLInfo->sock, (struct sockaddr *)& server, sizeof (struct sockaddr_in)) != 0) {
		CLOG_INFO ("bufssl_connect:Connect fail");
		rc = DDNSER_CONNECT;
		goto errorend;
	}
	*/ /* changed */
	if(fcntl( pSSLInfo->sock, F_SETFL, O_NONBLOCK )==-1) {
		//CLOG_NTFY("Can't fcntl set non-block");
		addLog(_LOGINFO, "Can't fcntl set non-block");
	}
	{ // connect with timeout 
		int retval;
		socklen_t sl;
		fd_set wfds;
		struct timeval tv;
		
		FD_ZERO(&wfds);
		FD_SET(pSSLInfo->sock, &wfds);
		tv.tv_sec  = BUFFALO_CONNECT_DELAY;
		tv.tv_usec = 0;
		connect (pSSLInfo->sock, (struct sockaddr *)& server, sizeof (struct sockaddr_in));
		retval = select(pSSLInfo->sock+1, NULL, &wfds, NULL, &tv);
		if(retval == -1) {
			//CLOG_INFO ("bufssl_connect:Select fail");
			addLog(_LOGINFO, "bufssl_connect:Select fail");
			rc = DDNSER_CONNECT;
			goto errorend;
		} else if(retval) {
			sl = (socklen_t)sizeof(retval);
			if(getsockopt(pSSLInfo->sock, SOL_SOCKET ,SO_ERROR ,&retval, &sl)==0) {
				if(retval != 0) {
					//CLOG_INFO ("bufssl_connect:Can't connect port");
					addLog(_LOGINFO, "bufssl_connect:Can't connect port");
					rc = DDNSER_CONNECT;
					goto errorend;
				}
				// connect success..
			} else {
				//CLOG_INFO ("bufssl_connect:getsockopt fail!!");
				addLog(_LOGINFO, "bufssl_connect:getsockopt fail!!");
				rc = DDNSER_CONNECT;
				goto errorend;
			}
		} else {
			//CLOG_INFO ("bufssl_connect:Connect Timeout");
			addLog(_LOGINFO, "bufssl_connect:Connect Timeout");
			rc = DDNSER_CONNECT;
			goto errorend;
		}
	}
	if(fcntl( pSSLInfo->sock, F_SETFL, O_SYNC )==-1) {
		//CLOG_NTFY("Can't fcntl set non-block");
		addLog(_LOGINFO, "Can't fcntl set non-block");
	}
	/* done 2004/12/16 */

	// Build SSL connection with server
	// (SSLv2/3 negotiation, Encryption, server cert., Encryption key..)
	SSL_set_fd (pSSLInfo->ssl, pSSLInfo->sock);
	if (SSL_connect (pSSLInfo->ssl) != 1) {
		//CLOG_INFO ("bufssl_connect:SSL Connect fail");
		addLog(_LOGINFO, "bufssl_connect:SSL Connect fail");
		rc = DDNSER_CONNECT;
		goto errorend;
	}
	
	if(bufssl_verify(pSSLInfo->ssl)) {
		//CLOG_INFO ("bufssl_connect:Verify certificate fail");
		addLog(_LOGINFO, "bufssl_connect:Verify certificate fail");
		rc = DDNSER_SSL_CTX_INVAL;
		goto errorend;
	}

	return 0;

errorend:
	bufssl_shutdown (pSSLInfo);
	return rc;
}

static int bufssl_request(SSLInfo* pSSLInfo, char* req, char* pStatus, const int iStatusLen)
{
	int len;
	int res;
	char	tmpbuf [MAX_HTTPBUF];
	
	res = SSL_write(pSSLInfo->ssl, req, strlen(req));
	if(res < strlen(req)) return -1;
	SSLf_init();

	while((len = SSLf_fgets (pSSLInfo->ssl, tmpbuf, sizeof (tmpbuf))) > 0) {
		if(len>3) {
			if(tmpbuf[0]>='0' && tmpbuf[0]<='9' &&
			   tmpbuf[1]>='0' && tmpbuf[1]<='9' &&
			   tmpbuf[2]>='0' && tmpbuf[2]<='9') {
				res = (tmpbuf[0]-'0')*100
					 +(tmpbuf[1]-'0')*10
					 +(tmpbuf[2]-'0');
				snprintf(pStatus, iStatusLen,"%s",tmpbuf);
				return res;
			}
		}
	}
	return -1;
}

void	ShutdownSSL (SSLInfo* pSSLInfo)
{
    // Shutdown the Connection
	//
	if (pSSLInfo->ssl) {
		SSL_shutdown (pSSLInfo->ssl);
    }
	if (pSSLInfo->sock >= 0) {
		close(pSSLInfo->sock);
	}
	if (pSSLInfo->ssl) {
		SSL_free (pSSLInfo->ssl);
	}
	if (pSSLInfo->ctx) {
		SSL_CTX_free (pSSLInfo->ctx);
	}
}

// ----------------------------------------------------------------
// { Appended by shirokawa @ NTT-DATA-BIZSYS 2013/05/22
// 指定した証明?が有効期間内かどうかを判定する
// 比較対象はシステ?内のカ??ダー??
static unsigned long asn1time_to_ul(ASN1_TIME *a_pAsn1time)
{
	unsigned long ulRet = 0;
	
	if(a_pAsn1time != NULL)
	{
		struct tm tmv;
		// 入力?式例 :  "121230151031Z"
		memset(&tmv, 0, sizeof(tmv));
		sscanf((char*)a_pAsn1time->data, "%02d%02d%02d%02d%02d%02dZ",
			&(tmv.tm_year),
			&(tmv.tm_mon),
			&(tmv.tm_mday),
			&(tmv.tm_hour),
			&(tmv.tm_min),
			&(tmv.tm_sec));
		bufssl_debug("*a_pAsn1time = %02d%02d%02d%02d%02d%02dZ",
			tmv.tm_year,
			tmv.tm_mon,
			tmv.tm_mday,
			tmv.tm_hour,
			tmv.tm_min,
			tmv.tm_sec);
		tmv.tm_year += 100;
		tmv.tm_mon -= 1;
#if 0
		{// 自然?式による日付表示（デバッグ用）
			char buf[1024] = {0};
			strftime(buf, sizeof(buf), "%Y/%m/%d %H:%M", &tmv);
			bufssl_debug("%s", buf);
		}
#endif
		// ??系によっては2038年問題に引っかかるので、暫定対策。
		// 一旦40年前の値を mktime() にかけて、40年ぶんの秒?を後で加算する
		// 2099年までしか通用しないア?ゴ?ズ?だが、どのみち上で年２?しか取っていない
		tmv.tm_year -= 40;
		ulRet = (unsigned long )mktime(&tmv);
		ulRet += (40UL * 365 * 24 * 60 * 60);	// 365日を40周加算
		ulRet += (10UL * 24 * 60 * 60);			// 2?29日を10周加算
	}
	bufssl_debug("return(%lx)", ulRet);
	return ulRet;
}
static int bufssl_isintime(char* certpath)
{
	FILE *fp;
	int iRet = -1;
	
	fp = fopen((const char *)certpath, "r");
	if(fp != NULL)
	{
		X509 *cert;
		ASN1_TIME *notbefore;
		ASN1_TIME *notafter;
		unsigned long now;
		
		cert = X509_new();
		cert = PEM_read_X509(fp, NULL, NULL, NULL);
		fclose(fp);
		
		notbefore = X509_get_notBefore(cert);
		notafter = X509_get_notAfter(cert);
		bufssl_debug("%s(%s-%s)", certpath, (char*)notbefore->data, (char*)notafter->data);
		
		now = (unsigned long)time(NULL);
		bufssl_debug("now = %lx", now);
		if((now >= asn1time_to_ul(notbefore)) && (now <= asn1time_to_ul(notafter)))
		{
			bufssl_debug("in time");
			iRet = 0;
		}
		else
		{
			bufssl_debug("not in time");
		}
		X509_free(cert);
	}
	else
	{// fopen error
		bufssl_debug("fopen(%s) error -%m", certpath);
	}
	bufssl_debug("return(%d)", iRet);
	return iRet;
}

void
update_bufddns() {

	char *b64user;
	char username[128];
	char password[128];
	char server[128];
	int 		res;
	int 		retry;
	short 		port;
	SSLInfo 	sslinfo;
	char 		sslreq[1024];
	char	httpbuf [MAX_HTTPBUF]={0};
	int checkvalue=0;
	int counter = 0;

	memset(username,'\0',sizeof(username));
	memset(password,'\0',sizeof(password));
	memset(server,'\0',sizeof(server));

	strcpy(username, nvram_safe_get("BufDDNS_DDNSID")); //[ID's Example: NIC-xxxxxxx] Need Decrypt & Only use xxxxxxx 
	strcpy(password, nvram_safe_get("BufDDNS_DDNSPWD"));//Need Decrypt
	//strcpy(server, nvram_safe_get("BufDDNS_ADDR"));//Need Decrypt
	strcpy(server, "ddnsauth2.buffalo.jp");

	//sleep(10); //Delay for checking the correct system time(Wait for NTP up)
	
	while (counter < 15) // wait NTP result max 15 seconds, otherwise just go ahead
	{
		//printf("counter = %d\n", counter);
		if (!strcmp("1", nvram_safe_get("checkntp_gettime")))
		{
			printf("checkntp_gettime is 1\n");
			break;
		}
		else
		{
			//printf("checkntp_gettime is not 1\n");
		}
		counter++;
		sleep(1);
	}
	

	printf("update_bufddns\n");

#ifdef CONFIG_NEW_DYNAMIC_DNS_BUFFALO
	if(bufssl_isintime(FILE_BUFFALO_SERVER_PUBLIC_NEWKEY) != 0)
#else
	if(bufssl_isintime(FILE_BUFFALO_SERVER_PUBLIC_KEY) != 0)
#endif
	{
		checkvalue=4;
		bufssl_debug("DoBuffaloDDNS canceled (cert is not in time)");
		goto exit_DoBuffaloDDNS;
	}

	retry = BUFFALO_CONNECT_RETRY;

	if (strlen(username) == 0 || strlen(password) == 0 || strlen(server) == 0)
	{
		checkvalue=3;
		goto exit_DoBuffaloDDNS;
	}

	do {
#ifdef CONFIG_NEW_DYNAMIC_DNS_BUFFALO
		if((res=bufssl_connect(server, PORT, &sslinfo,FILE_BUFFALO_SERVER_PUBLIC_NEWKEY)) != 0)
#else
		if((res=bufssl_connect(server, PORT, &sslinfo, FILE_BUFFALO_SERVER_PUBLIC_KEY)) != 0)
#endif
		{
			retry--;
			if(res != DDNSER_CONNECT || retry == 0) {
				//CLOG_INFO(" DoBuffaloDDNS:bufssl_connect fail");
				addLog(_LOGINFO, "DoBuffaloDDNS:bufssl_connect fail");
				checkvalue=2;
				goto exit_DoBuffaloDDNS;
			}
			continue;
		}
		break; // connect success
	} while(1);

	strcpy (httpbuf, "");

	sprintf(sslreq,"LOGIN\nUSERID:%s\nPASSWORD:%s\n.\n", username,password);
	//addLog(_LOGINFO, sslreq);

	res = bufssl_request(&sslinfo, sslreq, httpbuf, sizeof(httpbuf));

	if(res != BUF_COMMAND_SUCCESS) {
		//CLOG_INFO(" DoBuffaloDDNS:Login request fail");
		addLog(_LOGINFO, "DoBuffaloDDNS:Login request fail");
		res = DDNSER_AUTH;
		checkvalue=1;
		goto exit_DoBuffaloDDNS;
	}

	// IPアド?ス更新
	sprintf(sslreq,"MODIP\nHOSTNAME:%s\nDOMNAME:%s\nIPV4:%s\n.\n", 
					nvram_safe_get("BufDDNS_HOST"), nvram_safe_get("BufDDNS_DOM"), nvram_safe_get("WanCurrentIP"));
	addLog(_LOGINFO, sslreq);

	res = bufssl_request(&sslinfo, sslreq, httpbuf, sizeof(httpbuf));
	if(res != BUF_COMMAND_SUCCESS) {
		//CLOG_INFO(" DoBuffaloDDNS:Modify IP request fail");
		addLog(_LOGINFO, "DoBuffaloDDNS:Modify IP request fail");
		res = DDNSER_NOHOSTORDOMAIN;
		checkvalue=1;
		goto exit_DoBuffaloDDNS;
	}
	// ?グアウト
	sprintf(sslreq,"LOGOUT\n.\n");
	addLog(_LOGINFO, sslreq);

	res = bufssl_request(&sslinfo, sslreq, httpbuf, sizeof(httpbuf));
	if(res != BUF_COMMAND_SUCCESS) {
		//CLOG_INFO(" DoBuffaloDDNS:Logout request fail");
		addLog(_LOGINFO, "DoBuffaloDDNS:Logout request fail");
		checkvalue=1;
	}
	

exit_DoBuffaloDDNS:
	if (checkvalue == 1)
	{
		nvram_set("DDNSStatus", "0");
		ShutdownSSL (& sslinfo);
	}
	else if (checkvalue == 2)
	{
		nvram_set("DDNSStatus", "0");
		addLog(_LOGINFO, "DoBuffaloDDNS: bufssl_connect fail 2");
	}
	else if (checkvalue == 3)
	{
		nvram_set("DDNSStatus", "0");
		addLog(_LOGINFO, "DoBuffaloDDNS: some parameters are null");
	}
	else if (checkvalue == 4)
	{
		nvram_set("DDNSStatus", "0");
		addLog(_LOGINFO, "DoBuffaloDDNS: DoBuffaloDDNS canceled (cert is not in time)");
	}
	else
	{
		nvram_set("DDNSStatus", "1");
		ShutdownSSL (& sslinfo);
	}
}
