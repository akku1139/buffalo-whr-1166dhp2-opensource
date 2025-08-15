// +++ Gemtek
#define		_GTK_Added_ //Mark it. It seems has problem.
// --- Gemtek
/* String matching match for iptables
 *
 * (C) 2005 Pablo Neira Ayuso <pablo@eurodev.net>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 */

#include <linux/gfp.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/skbuff.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_string.h>
#include <linux/textsearch.h>

// +++ Gemtek
#ifdef		_GTK_Added_
#include <net/ip.h>

#if 		0
#define		P_DEBUG		printk
#else
#define		P_DEBUG(format, args...)
#endif
#endif		/* end of _GTK_Added_ */
// --- Gemtek
MODULE_AUTHOR("Pablo Neira Ayuso <pablo@eurodev.net>");
MODULE_DESCRIPTION("Xtables: string-based matching");
MODULE_LICENSE("GPL");
MODULE_ALIAS("ipt_string");
MODULE_ALIAS("ip6t_string");
// +++ Gemtek
#ifdef		_GTK_Added_
#if 0
char		*GTKStringMatch_ForDNS ( char *PatternString , char *UdPktHdr , int PatternStringLength , int WholeUdPktLength , int pkt_type )
{
	char		*k = UdPktHdr + ( WholeUdPktLength - PatternStringLength );
	char		*t = UdPktHdr;
	char		str_buf [ XT_STRING_MAX_PATTERN_SIZE ] , *p_char = NULL , *needle_start = NULL , *index1 = NULL , *index2 = NULL;
	int		tok_length = 0 , needle_start_located = 0 , end_in_slash = 0 , start_with_dot = 0 , TmpLength = 0;
	char		str_buf_bak [ XT_STRING_MAX_PATTERN_SIZE ] , *TmpPrt = NULL;

	memset ( str_buf , '\0' , sizeof ( str_buf ) );
	memset ( str_buf_bak , '\0' , sizeof ( str_buf_bak ) );

	P_DEBUG ( "%s(%d) OsborneTest0: PatternString=%p or %s, UdPktHdr=%p, PatternStringLength=%d, WholeUdPktLength=%d, pkt_type=%d,\n" ,
			__FUNCTION__ , __LINE__ , PatternString , PatternString , UdPktHdr , PatternStringLength , WholeUdPktLength , pkt_type );

	p_char = PatternString;
	P_DEBUG ( "= 1. %s =\n" , p_char );

	while ( '.' == *p_char ) {
		start_with_dot = 1;
		p_char++;
	}

	P_DEBUG ( "= 2. %s =\n" , p_char );
	strcpy ( str_buf , p_char );
	P_DEBUG ( "= 3. %s =\n" , p_char );
	P_DEBUG ( "= 4. %s =\n" , str_buf );

	TmpLength = strlen ( str_buf );
	if ( '/' == str_buf [ TmpLength - 1 ] ) {
		str_buf [ TmpLength - 1 ] = '\0';
		end_in_slash = 1;
	}
	P_DEBUG ( "= 5. %s =\n" , str_buf );

	/* Now we've got a UDP packet to deal with.. */
	strcpy ( str_buf_bak , str_buf );
	P_DEBUG ( "= 6. str_buf_bak = %s =\n" , str_buf_bak );
	P_DEBUG ( "= 7. str_buf = %s =\n" , str_buf );
	TmpPrt = str_buf;
	p_char = strsep ( &( TmpPrt ) , "." );
	TmpPrt = NULL;
	tok_length = strlen ( p_char );
	P_DEBUG ( "= 7.1 str_buf = %s =\n" , str_buf );
	P_DEBUG ( "= 8. p_char = %s =\n" , p_char );
	P_DEBUG ( "= 8.1 tok_length = %d =\n" , tok_length );

	P_DEBUG ( "%s(%d) OsborneTest A, t=%p, k=%p, p_char=%s, tok_length=%d\n" ,
		__FUNCTION__ , __LINE__ , t , k , p_char , tok_length );

	while ( t <= k ) {
		if ( !memcmp ( t , p_char , tok_length ) ) {
			char		str_buf_inner [ XT_STRING_MAX_PATTERN_SIZE ] , *p_char_2 = NULL;
			int		tok_length_2 = 0;

			memset ( str_buf_inner , '\0' , sizeof ( str_buf_inner ) );

			P_DEBUG ( "= 9. str_buf_bak = %s =\n" , str_buf_bak );
			strcpy ( str_buf_inner , str_buf_bak );
			P_DEBUG ( "= 10. str_buf_inner = %s =\n" , str_buf_inner );
			TmpPrt = str_buf_inner;
			p_char_2 = strsep ( &( TmpPrt ) , "." );
			TmpPrt = NULL;
			P_DEBUG ( "= 11. str_buf_inner = %s =\n" , str_buf_inner );
			P_DEBUG ( "= 12. p_char_2 = %s =\n" , p_char_2 );
			tok_length_2 = strlen ( p_char_2 );
			P_DEBUG ( "= 13. tok_length_2 = %d =\n" , tok_length_2 );

			if ( !needle_start_located ) {
				needle_start = t;
				needle_start_located = 1;
			}
			index1 = t;

			P_DEBUG ( "%s(%d) OsborneTest D1, p_char_2=%p, index1=%p or %s\n" ,
				__FUNCTION__ , __LINE__ , p_char_2 , index1 , index1 );

			do {
				TmpPrt = NULL;
				p_char_2 = strsep ( &(TmpPrt) , "." );
				TmpPrt = NULL;

				if ( !p_char_2 ) {
					if ( end_in_slash ) {
						P_DEBUG ( "%s(%d) OsborneTest F, needle_start=%p or %s, strlen(str_buf_bak)=%d, *(needle_start + strlen(str_buf_bak))=%d,\n" ,
								__FUNCTION__ , __LINE__ , needle_start , needle_start , strlen ( str_buf_bak ) , *( needle_start + strlen ( str_buf_bak ) ) );
						if ( 0 == *( needle_start + strlen ( str_buf_bak ) ) ) {
							if ( start_with_dot ) 	{
								P_DEBUG ( "%s(%d) OsborneTest H, needle_start=%p, UdPktHdr=%p,\n" , 
										__FUNCTION__ , __LINE__ , needle_start , UdPktHdr );
								if ( ( needle_start - 1 ) >= UdPktHdr && *( needle_start - 1 ) <= 16 ) {
									P_DEBUG ( "%s(%d) OsborneTest8.1, needle_start=%s,\n" , __FUNCTION__ , __LINE__ , needle_start );
									return	needle_start;
								} else {
									P_DEBUG ( "%s(%d) OsborneTest8.2, NULL\n" , __FUNCTION__ , __LINE__ );
									return	NULL;
								}
							} else {
								P_DEBUG ( "%s(%d) OsborneTest8.3, needle_start=%s,\n" , __FUNCTION__ , __LINE__ , needle_start );
								return	needle_start;
							}
						} else {
							needle_start_located = 0;
							t = index1; //Osborne: do some offset addition here to speed up. Can be removed for safety.
							P_DEBUG ( "%s(%d) OsborneTest9, break, t=index1=%p or %s,\n", __FUNCTION__, __LINE__, t, t );
							break; // PatternString not found.
						}
					} else {
						P_DEBUG ( "%s(%d) OsborneTest10, needle_start=%s,\n", __FUNCTION__, __LINE__, needle_start );
						return	needle_start;	// No more tokens. PatternString is supposed to be found.
					}
				}

				index2 = index1 + tok_length_2 + 1;
				tok_length_2 = strlen ( p_char_2 );
				P_DEBUG ( "%s(%d) OsborneTest I, index2=%p or %s, p_char_2=%s, tok_length_2=%d\n", __FUNCTION__, __LINE__, index2, index2, p_char_2, tok_length_2 );

				if ( memcmp ( index2 , p_char_2 , tok_length_2 ) ) {
					needle_start_located = 0;
					t = index1;	//Osborne: do some offset addition here to speed up. Can be removed for safety.
					P_DEBUG ( "%s(%d) OsborneTest11, break, t=index1=%p or %s,\n" , __FUNCTION__ , __LINE__ , t , t );
					break;		// PatternString not found.
				}

				index1 = index2;
			} while ( p_char_2 );
		}
		t++;
	}

	P_DEBUG ( "%s(%d) OsborneTest14, NULL\n", __FUNCTION__, __LINE__ );
	return	NULL;
}
#endif
char *GTKStringMatch_ForDNS(char *PatternString, char *UdPktHdr, int PatternStringLength, int WholeUdPktLength, int pkt_type)
{
	char *k = UdPktHdr + (WholeUdPktLength - PatternStringLength);
	char *t = UdPktHdr;
	char str_buf[XT_STRING_MAX_PATTERN_SIZE], *p_char = NULL;
	int start_with_dot = 0;
	
	/******************************
	from iptables rule:
	1) exact match: www.buffalo.jp => www.buffalo.jp
	2) star match: *.buffalo.jp => .buffalo.jp
	******************************/
	
	// www.abc.com.tw => 03 www 03 abc 03 com 02 tw 00 (hex)
	char formatted_pattern[XT_STRING_MAX_PATTERN_SIZE]; // GUI limit is 32
	char str_buf_format[XT_STRING_MAX_PATTERN_SIZE];
	char *pstr_buf_format = NULL;
	char *ptoken = NULL;
	int len_ptr = 0;
	int i = 0;
	int t_index = 0; // indicate how many byte shifted
	
	memset(str_buf, '\0', sizeof(str_buf));

	memset(formatted_pattern, '\0', sizeof(formatted_pattern));
	memset(str_buf_format, '\0', sizeof(str_buf_format));

	p_char = PatternString;
	
	while( '.' == *p_char ) 
	{
		start_with_dot = 1;
		p_char++;
	}

	strcpy(str_buf, p_char);

	strcpy(str_buf_format, str_buf); // str_buf_format is for formatted_pattern

	strcpy(formatted_pattern+1, str_buf); // first byte is for length of first token
	
	*(formatted_pattern+strlen(str_buf)+1) = 0x00; // last byte is end sign of DNS domain in packet: 0x00
		
	pstr_buf_format = str_buf_format;
	for (; ; )
	{
		ptoken = strsep( &pstr_buf_format, "." );
		if (pstr_buf_format == NULL) // no more dot is found
		{
			*(formatted_pattern+len_ptr) = strlen(ptoken); // fill the length of the token
			break; // last token, break
		}
		else // dot is found
		{
			*(formatted_pattern+len_ptr) = strlen(ptoken); // fill the length of the token
			len_ptr += (1 + strlen(ptoken)); // shift the index
		}
	}
	
	// below print result is not the same as real situation
	//printk("strmatch: formatted_pattern=[%s], length is [%d]\n", formatted_pattern, strlen(formatted_pattern));
	// so print the result by below method:
#if 0
	for ( i=0 ; i<strlen(str_buf)+2 ; i++ ) // legnth is pattern length plus first and last additional byte
	{
		printk("[%02X]", formatted_pattern[i]);
	}
	printk("\n");
#endif
	/* Now we've got a UDP packet to deal with.. */
	
	while ( t < k ) // need to compare from the first additional byte
	{
		int ismatch = 0;
		
		if ( !memcmp( t, formatted_pattern, strlen(str_buf)+2) ) 
		{
			if (start_with_dot == 0) // exact match
			{
				if (t_index>=2) // if there are 2 bytes, do strict check for exact match
				{
					if (t-1 != NULL && t-2 != NULL)
					{
						if (*(t-1)==0x00 && *(t-2)==0x00) // Additional RRs in DNS query must be 0x00 0x00
						{
							ismatch = 1;
						}
					}
				}
			}
			else
			{
				ismatch = 1;
			}
			
			if (ismatch == 1)
				return t;
			
		}
		t++;
		t_index++;
	}

	return	NULL;
}
#endif		/* end of _GTK_Added_ */
// --- Gemtek
static bool
string_mt(const struct sk_buff *skb, struct xt_action_param *par)
{
	const struct xt_string_info *conf = par->matchinfo;
	struct ts_state state;
	bool invert;

	memset(&state, 0, sizeof(struct ts_state));
	invert = conf->u.v1.flags & XT_STRING_FLAG_INVERT;
// +++ Gemtek
#ifdef		_GTK_Added_
	struct iphdr		*ip = ip_hdr(skb);
	unsigned int		hlen = 0 , nlen = 0 , IPHdrLength = 0 , IPktTotalLength = 0;
	unsigned char	*needle = NULL , *haystack = NULL;

	if ( !ip ) { return 0; }

	/* only for IPv4 & UDP packet ( port 53 for DNS ) */
	if ( ( 4 == ip->version ) && ( IPPROTO_UDP == ip->protocol ) ) {
		P_DEBUG ( "== IPv4 & IPPROTO_UDP ==\n" );

		IPktTotalLength = ((unsigned int) ntohs ( ip->tot_len ));
		IPHdrLength = ((unsigned int) ( ip->ihl * 4 ));

		/* To get the length of pattern */
		nlen = ((unsigned int) conf->patlen);
		P_DEBUG ( "+ The length of pattern :: nlen = %d +\n" , nlen );

		/* To get the length of whole UDP packet ( include header & payload ) */
		hlen = (unsigned int) ( IPktTotalLength - IPHdrLength );
		P_DEBUG ( "+ The length of whole UDP packet :: hlen = %d +\n" , hlen );

		if ( nlen > hlen ) { return 0; }

		/* To retrieve the pattern */
		needle = ((unsigned char *) conf->pattern);
		P_DEBUG ( "+ The pattern :: needle = %s +\n" , needle );

		/* Point to the beginning of UDP header */
		haystack = (unsigned char *) (((unsigned char *) ip) + IPHdrLength);

		return	( ( NULL != GTKStringMatch_ForDNS ( needle , haystack , nlen , hlen , ip->protocol ) ) ^ invert );
	}
#endif		/* end of _GTK_Added_ */
// --- Gemtek

	return (skb_find_text((struct sk_buff *)skb, conf->from_offset,
			     conf->to_offset, conf->config, &state)
			     != UINT_MAX) ^ invert;
}

#define STRING_TEXT_PRIV(m) ((struct xt_string_info *)(m))

static int string_mt_check(const struct xt_mtchk_param *par)
{
	struct xt_string_info *conf = par->matchinfo;
	struct ts_config *ts_conf;
	int flags = TS_AUTOLOAD;

	/* Damn, can't handle this case properly with iptables... */
	if (conf->from_offset > conf->to_offset)
		return -EINVAL;
	if (conf->algo[XT_STRING_MAX_ALGO_NAME_SIZE - 1] != '\0')
		return -EINVAL;
	if (conf->patlen > XT_STRING_MAX_PATTERN_SIZE)
		return -EINVAL;
	if (conf->u.v1.flags &
	    ~(XT_STRING_FLAG_IGNORECASE | XT_STRING_FLAG_INVERT))
		return -EINVAL;
	if (conf->u.v1.flags & XT_STRING_FLAG_IGNORECASE)
		flags |= TS_IGNORECASE;
	ts_conf = textsearch_prepare(conf->algo, conf->pattern, conf->patlen,
				     GFP_KERNEL, flags);
	if (IS_ERR(ts_conf))
		return PTR_ERR(ts_conf);

	conf->config = ts_conf;
	return 0;
}

static void string_mt_destroy(const struct xt_mtdtor_param *par)
{
	textsearch_destroy(STRING_TEXT_PRIV(par->matchinfo)->config);
}

static struct xt_match xt_string_mt_reg __read_mostly = {
	.name       = "string",
	.revision   = 1,
	.family     = NFPROTO_UNSPEC,
	.checkentry = string_mt_check,
	.match      = string_mt,
	.destroy    = string_mt_destroy,
	.matchsize  = sizeof(struct xt_string_info),
	.me         = THIS_MODULE,
};

static int __init string_mt_init(void)
{
	return xt_register_match(&xt_string_mt_reg);
}

static void __exit string_mt_exit(void)
{
	xt_unregister_match(&xt_string_mt_reg);
}

module_init(string_mt_init);
module_exit(string_mt_exit);
