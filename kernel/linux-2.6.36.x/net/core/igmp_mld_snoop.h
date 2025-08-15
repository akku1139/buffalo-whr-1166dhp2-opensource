/***************************************************************
**Gemtek +++ 20081124 ---
**IGMP Snooping(IPv4) function & MLD Snooping(IPv6) function
**References from:
**
**linux/drivers/net/wireless/rt2860v2/common/igmp_snoop.c
**linux/drivers/net/wireless/rt2860v2/include/igmp_snoop.h
**linux/drivers/net/wireless/rt2860v2/include/ipv6.h
**
****************************************************************/
typedef		bool							BOOLEAN;
typedef		unsigned char*		PUCHAR;
typedef		unsigned int			UINT16;
typedef		unsigned char			UCHAR;
typedef		unsigned char			UINT8;
typedef		unsigned int			UINT32;
typedef		unsigned short		USHORT;

typedef struct _rt_ipv6_ext_hdr_
{
	UCHAR	nextProto; // Indicate the protocol type of next extension header.
	UCHAR	extHdrLen; // optional field for msg length of this extension header which didn't include the first "nextProto" field.
	UCHAR	octets[1]; // hook to extend header message body.
}RT_IPV6_EXT_HDR, *PRT_IPV6_EXT_HDR;

int parseWANPkt(struct sk_buff *skb, int fromWAN, int ipv6passthru);
void IGMPMLD_LAN_Processor(struct sk_buff *skb, int devIF);
int insertGroup(char* GroupId, char* SrcMAC, int insertPoint, int devIF);
int insertMember(char* GroupId, char* SrcMAC, int search, int devIF);
int insertMAC(char* SrcMAC, int multicast_flag);
int removeGroup(int search);
int removeMember(int search, int msearch);
int removeMAC(char* SrcMAC);
int isMACexist(char *mac);
static inline void mcastIP2MAC(PUCHAR pIpAddr, PUCHAR *ppMacAddr, UINT16 ProtoType);
static inline BOOLEAN IPv6ExtHdrHandle(RT_IPV6_EXT_HDR	*pExtHdr, UCHAR	*pProto, UINT32 *pOffset);
static inline BOOLEAN IsSupportedMldMsg(UINT8 MsgType) ;
int isICMPv6Pkt(struct sk_buff *skb);
void InitGTK_IGMPMLDTbl( void );
void InitGTK_MulticastMACTbl( void );
int igmp_snoop_system_configuration( void );
int mld_snoop_system_configuration( void );
int snoop_mac_system_configuration( void );

void updateMldAgingTime(int search);
void updateMacM2UFlag(char *mac, int M2U_flag);
void checkMldAgingTime(void);
int rearrangeMember(int search, int msearch);
void praseMacStr2Array(char *mac, char *array);
int checkIF2Multicast(int search);

static struct	proc_dir_entry		*igmp_snoop = NULL;
static struct	proc_dir_entry		*mld_snoop = NULL;
static struct	proc_dir_entry		*snoop_mac = NULL;

#define		IGMP_PROTOCOL_DESCRIPTOR		0x02
#define 	IPV6_NEXT_HEADER_ICMPV6			0x3a

#define		MODE_IS_INCLUDE							1
#define		MODE_IS_EXCLUDE							2
#define		CHANGE_TO_INCLUDE_MODE			3
#define		CHANGE_TO_EXCLUDE_MODE			4
#define		ALLOW_NEW_SOURCES						5
#define		BLOCK_OLD_SOURCES						6

#define		IGMP_V1_MEMBERSHIP_REPORT		0x12
#define 	IGMP_V2_MEMBERSHIP_REPORT		0x16
#define 	IGMP_LEAVE_GROUP						0x17
#define 	IGMP_V3_MEMBERSHIP_REPORT		0x22

#define 	MLD_V1_LISTENER_REPORT			131
#define 	MLD_V1_LISTENER_DONE				132
#define 	MLD_V1_ROUTER_ADVERTISEMENT	134
#define 	MLD_V1_ROUTER_SOLICITATION	135
#define 	MLD_V2_LISTERNER_REPORT			143

// defined as sequence in IPv6 header
#define		IPV6_NEXT_HEADER_HOP_BY_HOP				0x00	// 0
#define 	IPV6_NEXT_HEADER_DESTINATION			0x3c	// 60
#define 	IPV6_NEXT_HEADER_ROUTING					0x2b	// 43
#define 	IPV6_NEXT_HEADER_FRAGMENT					0x2c	// 44
#define 	IPV6_NEXT_HEADER_AUTHENTICATION		0x33  // 51
#define 	IPV6_NEXT_HEADER_ENCAPSULATION		0x32  // 50, RFC-2406
#define 	IPV6_NEXT_HEADER_NONE							0x3b	// 59

#define		IPV6_HDR_LEN			40
#define 	IPV6_ADDR_LEN 		16

#define		SNOOPING_MULTICAST_2G			0x001
#define		SNOOPING_MULTICAST_5G			0x010
#define		SNOOPING_MULTICAST_LAN			0x100

/* IPv6 Address related structures */
typedef struct rt_ipv6_addr_
{
	union
	{
		UCHAR		ipv6Addr8[16];
		USHORT	ipv6Addr16[8];
		UINT32	ipv6Addr32[4];
	}addr;
#define ipv6_addr				addr.ipv6Addr8
#define ipv6_addr16			addr.ipv6Addr16
#define ipv6_addr32			addr.ipv6Addr32
}RT_IPV6_ADDR, *PRT_IPV6_ADDR;

/*IPv6 Header related structures */
typedef struct _rt_ipv6_hdr_
{
	UINT32 				ver:4,
								trafficClass:8,
        		  	flowLabel:20;
	USHORT 				payload_len;
	UCHAR  				nextHdr;
	UCHAR  				hopLimit;
	RT_IPV6_ADDR  srcAddr;
	RT_IPV6_ADDR	dstAddr;
}RT_IPV6_HDR, *PRT_IPV6_HDR;

/* ICMPv6 related structures */
typedef struct _rt_ipv6_icmpv6_hdr_
{
	UCHAR		type;
	UCHAR		code;
	USHORT	chksum;
	UCHAR		octets[1]; //hook to extend header message body.
}RT_ICMPV6_HDR, *PRT_ICMPV6_HDR;



//*******************End of igmp_mld_snoop.h****************************************************
