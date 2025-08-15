
/**********************************************************
*
*  BUFFALO CONFIDENTIAL
*
*  Copyright 1998-2010 Buffalo Inc. All rights reserved
*
************************************************************/

//	bufddns.h
//

#include <openssl/crypto.h>
#include <openssl/x509.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#define	SYSLOG_DDNS_TITLE	"DDNS"

//	Client info.
//
#define	MAX_HTTPBUF			(1024)	// max. HTTP request/response length
#define	MAX_URLBUF			(64)	// max. URL length
#define	MAX_PATHBUF			(128)	// max. action path length
#define	MAX_PAGEIDBUF		(32)	// max. HTTP page id
#define	MAX_SESSIONIDBUF	(32)	// max. HTTP session id
#define	MAX_JSESSIONIDBUF	(64)	// max. JSESSIONID
#define	MAX_SUCCESS			(32)

#define	MAX_ENABLE			(2)
#define	MAX_SRVID			(5)
#define	MAX_USERNAME		(64)
#define	MAX_PASSWORD		(64)
#define	MAX_HOSTNAME		(128)
#define	MAX_DOMAINNAME		(256)
#define	MAX_IPADDRESS		(20)
#define	MAX_EXPIRED			(5)
#define	MAX_UPDATEDAYS		(5)

#define	MAX_WANIFNAME		(64)


#define DDNS_STATUS_FILE 		"/var/run/ddnsc.info"
#define DDNS_FAIL_COUNTER_FILE  "/var/run/ddnsc.fail"

/*  DDNS_STATUS_FILE には、以下の値x-1 して格納するので、
    正の値で比較すること
*/
#define DDNSER_SUCCESS          (0)     //更新成功

#define DDNSER_INVALIDARG       (-1)    //更新失敗：IPアドレス未取得です
#define DDNSER_FINDPARAM        (-2)    //更新失敗：システムが異常です
#define DDNSER_REPLACETAG       (-3)    //更新失敗：システムが異常です
#define DDNSER_TOBASE64         (-4)    //更新失敗：システムが異常です
#define DDNSER_NOTSUPPORTED     (-5)    //更新失敗：システムが異常です
//  { Appended by jinno @ NTT-DATA-ITEC 2006/11/24
#define DDNSER_EXT_PARAM        (-6)    //更新失敗：外部パラメータ異常(NAT=OFF/IP Unnumberd)
//  } Appended by jinno @ NTT-DATA-ITEC 2006/11/24

#define DDNSER_SOCKET           (-11)   //更新失敗：システムが異常です
#define DDNSER_CONNECT          (-12)   //更新失敗：サーバへの接続失敗
#define DDNSER_GETPROTOBYNAME   (-13)   //更新失敗：システムが異常です
#define DDNSER_GETHOSTBYNAME    (-14)   //更新失敗：サーバが見つかりません
#define DDNSER_SENDDATA         (-15)   //更新失敗：データ送受信に失敗
#define DDNSER_RECVDATA         (-16)   //更新失敗：データ送受信に失敗
#define DDNSER_SSL_CTX_NEW      (-17)   //更新失敗：システムが異常です
#define DDNSER_SSL_NEW          (-18)   //更新失敗：システムが異常です
#define DDNSER_RCVTIMEOUT       (-19)   //更新失敗：データ送受信に失敗
#define DDNSER_ILLRESPONSE      (-20)   //更新失敗：サーバに更新を拒否されました
#define DDNSER_SSL_CTX_INVAL    (-21)   //更新失敗：SSL認証失敗/時刻設定をご確認ください

#define DDNSER_REJECTBYSVR      (-30)   //更新失敗：サーバに更新を拒否されました
#define DDNSER_AUTH             (-31)   //更新失敗：認証に失敗
#define DDNSER_NOHOSTORDOMAIN   (-32)   //更新失敗：ドメイン更新が確認できません
#define DDNSER_ISPRIVATE        (-33)   //更新失敗：WAN側IPアドレスにプライベートアドレスが使用されています
#define DDNSER_OVER_FAIL        (-34)   //連続して更新に失敗したため、更新を一時停止しています
#define DDNSER_STOP             (-997)  //停止中
#define DDNSER_CHECK_MODIFY     (-998)  //確認中：ドメインの更新を確認しています
#define DDNSER_NOW_SETTING      (-999)  //更新中

typedef struct {
	SSL*	ssl;
	SSL_CTX* ctx;
	int		sock;
} SSLInfo;

