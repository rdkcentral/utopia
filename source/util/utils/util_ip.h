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

#ifndef __UTIL_IP_H__
#define __UTIL_IP_H__

/**
* @brief Validate an IPv6 address string (rejects the unspecified address).
* @retval 1 if valid, 0 otherwise.
*/
int IsValidIPv6Addr(char* ip_addr_string);

/**
* @brief Validate an IPv4 address string (rejects 0.0.0.0, broadcast and multicast).
* @retval 1 if valid, 0 otherwise.
*/
int IsValidIPv4Addr(char* ip_addr_string);

#endif /* __UTIL_IP_H__ */
