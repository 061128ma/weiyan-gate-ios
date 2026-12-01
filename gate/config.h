// 微验 v2 接入配置（应用 86528）
#ifndef PGATE_CONFIG_H
#define PGATE_CONFIG_H

#define WY_HOST          @"wy.llua.cn"
#define WY_TOKEN         @"62979525bc6b356ee963d82c3be5660f"
#define WY_APPKEY        @"3IyW1v597hGsi7VW"

// 对称管道参数（来自接入代码）
#define WY_K1            @"dwq05IbO"
#define WY_K3            @"ThptgLUsqnq"
#define WY_B64           @"qOGEXW7cKjpw39dJHRfQgD2xyke0tB5nMFo8sPzCNbaU_r1-vTiV6YZLSuAI4mhl"

// 接口
#define WY_LOGIN_ID      @"FCBEC263B"
#define WY_LOGIN_CODE    6300
#define WY_UNBIND_ID     @"E08991ABC"
#define WY_UNBIND_CODE   7690

// 响应字段
#define WY_F_CODE        @"r5b8f3aead1ddd6cc62a234de9bf592eb"
#define WY_F_MSG         @"d94663cb7d5d3c464de4a1f1f925dcdd8"
#define WY_F_TIME        @"f45ab31749da4abd539f42d82e0bac80c"
#define WY_F_VIP         @"x6b29c3bec500a2acad239890517a4313"
#define WY_F_C7          @"c7feca2bb9c2dd422fe8df35d8b6e13a9"
#define WY_F_MODE        @"v81294fa7a12ccdb21701bed302a77866"
#define WY_F_COUNT       @"f313eb8e138d311fea4b92de5d2de84a3"
#define WY_F_WKEY        @"wb352f0cfb3418c2cbbde367418e4269d"
#define WY_W_VAL         @"41d5e8454046714574a1dac3f2a72756"

// 行为
// 1 = 观察模式（失败也放行，只写日志）；0 = 强制模式
#define GATE_MODE_OBSERVE 1

#endif
