/*
 * If not stated otherwise in this file or this component's Licenses.txt file the
 * following copyright and licenses apply:
 *
 * Copyright 2015 RDK Management
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
*/

#include <string.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "util_ip.h"

int IsValidIPv6Addr(char* ip_addr_string)
{
    struct in6_addr addr;

    if(ip_addr_string == NULL)
        return 0;

    if(!inet_pton(AF_INET6, ip_addr_string, &addr))
    {
        return 0;
    }

    /* "::" and all-zero spellings (e.g. ::0) are unspecified, not valid */
    if (IN6_IS_ADDR_UNSPECIFIED(&addr))
    {
        return 0;
    }
    return 1;
}

int IsValidIPv4Addr(char* ip_addr_string)
{
    int ret = 1;
    struct in_addr ip_value;

    if(ip_addr_string == NULL)
        return 0;

    if(!inet_pton(AF_INET, ip_addr_string, &(ip_value.s_addr)))
    {
        return 0;
    }

    /* Here non valid IPv4 address are
     * 1) 0.0.0.0
     * 2) 255.255.255.255
     * 3) multicast addresses
     */
    if( (0 == strcmp("0.0.0.0", ip_addr_string)) ||
        (0 == strcmp("255.255.255.255", ip_addr_string)) ||
        (IN_MULTICAST(ntohl(inet_addr(ip_addr_string) ))))
    {
        ret = 0;
    }

    return ret;
}
