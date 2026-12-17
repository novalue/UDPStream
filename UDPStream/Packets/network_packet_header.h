#pragma once

#include "../Tools/nv_types.h"

enum network_data_type : byte {
	NETWORK_DATA_TYPE_UNKNOWN = 0,
	NETWORK_DATA_TYPE_AUTH = 1,
	NETWORK_DATA_TYPE_AUDIO = 2,
	NETWORK_DATA_TYPE_VIDEO = 3,
	NETWORK_DATA_TYPE_COMMAND = 4,
	NETWORK_DATA_TYPE_CONTROL = 5,
	NETWORK_DATA_TYPE_RAW = 6
};

#pragma pack(push, 1)
struct network_packet_header {
	u64 Timestamp;
	// The signature is used to identify the connection, being updated by the server every new tick. 
	// The client must use the same signature to send data to the server, otherwise the server will kick the client.
	u32 Signature;				
	u32 ClientID;
	u32 DataSize;
	network_data_type DataType;
	byte Loopback;
	byte Flags;
};
#pragma pack(pop)