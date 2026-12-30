//
// DualLoginCP - Common UI field definitions (1 password box + Submit button)
//

#pragma once
#include "helpers.h"

enum SAMPLE_FIELD_ID
{
    SFI_TILEIMAGE     = 0,
    SFI_LABEL         = 1,
    SFI_LARGE_TEXT    = 2,
    SFI_PASSWORD      = 3,
    SFI_SUBMIT_BUTTON = 4,
    SFI_NUM_FIELDS    = 5,
};

struct FIELD_STATE_PAIR
{
    CREDENTIAL_PROVIDER_FIELD_STATE cpfs;
    CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE cpfis;
};

static const FIELD_STATE_PAIR s_rgFieldStatePairs[] =
{
    { CPFS_DISPLAY_IN_BOTH,          CPFIS_NONE    }, // SFI_TILEIMAGE
    { CPFS_HIDDEN,                   CPFIS_NONE    }, // SFI_LABEL
    { CPFS_DISPLAY_IN_BOTH,          CPFIS_NONE    }, // SFI_LARGE_TEXT
    { CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_FOCUSED }, // SFI_PASSWORD
    { CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_NONE    }, // SFI_SUBMIT_BUTTON
};

static const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR s_rgCredProvFieldDescriptors[] =
{
    { SFI_TILEIMAGE,     CPFT_TILE_IMAGE,    L"Image",                                     CPFG_CREDENTIAL_PROVIDER_LOGO  },
    { SFI_LABEL,         CPFT_SMALL_TEXT,    L"DualLoginCP",                               CPFG_CREDENTIAL_PROVIDER_LABEL },
    { SFI_LARGE_TEXT,    CPFT_LARGE_TEXT,    L"\u0110\u0103ng nh\u1EADp h\u1EC7 th\u1ED1ng"                               },
    { SFI_PASSWORD,      CPFT_PASSWORD_TEXT, L"M\u1EADt kh\u1EA9u"                                                        },
    { SFI_SUBMIT_BUTTON, CPFT_SUBMIT_BUTTON, L"\u0110\u0103ng nh\u1EADp"                                                  },
};
