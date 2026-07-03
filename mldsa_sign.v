// ============================================================================
// mldsa_sign.v  -  ML-DSA (FIPS 204) Sign_internal, deterministic (rnd=0).
// Built in stages; STAGE 1 = skDecode + NTT(s1,s2,t0) + mu + rhopp.
// svec polyvec layout (64 polys):
//   s1hat 0..l-1   h 4..7   s2hat 8..k-1+8   t0hat 16..k-1+16
//   y 24.. yhat 32.. w 40.. z 44.. acc 48 c 49 chat 50 pw 51
//   w_cs2 52.. ct0 56.. inv 60 row 61
// ============================================================================
`default_nettype none
module mldsa_sign (
    input  wire clk, rst_n, start,
    input  wire [3:0]  kk, ll,
    input  wire        eta4, g1_20, g2_32,
    input  wire [7:0]  tau, ctb, omega,
    input  wire [22:0] zbound, r0bound, ct0bound,   // g1-beta, g2-beta, g2
    input  wire [12:0] msglen,
    output reg         busy, done,
    output reg  [12:0] siglen,
    input  wire        sk_we,  input wire [12:0] sk_waddr,  input wire [7:0] sk_wdata,
    input  wire        msg_we, input wire [12:0] msg_waddr, input wire [7:0] msg_wdata,
    // debug reads
    input  wire [5:0]  sv_praddr, input wire [7:0] sv_caddr, output reg signed [31:0] sv_rdata,
    input  wire [6:0]  mu_raddr,   output reg [7:0] mu_rdata,
    input  wire [6:0]  rp_raddr,   output reg [7:0] rp_rdata,
    input  wire [6:0]  ct_raddr,   output reg [7:0] ct_rdata,
    input  wire [12:0] sig_raddr,  output reg [7:0] sig_rdata
);
    localparam Q = 32'sd8380417, D = 13;

    reg [7:0] skbuf [0:4895];
    reg [7:0] msgbuf[0:6143];
    reg signed [31:0] svec [0:16383];
    reg [7:0] rhobuf[0:31], Kbuf[0:31], trbuf[0:63], mubuf[0:63], rhoppbuf[0:63];

    always @(posedge clk) begin
        if (sk_we)  skbuf[sk_waddr]   <= sk_wdata;
        if (msg_we) msgbuf[msg_waddr] <= msg_wdata;
        sv_rdata <= svec[{sv_praddr, sv_caddr}];
        mu_rdata <= mubuf[mu_raddr[5:0]];
        rp_rdata <= rhoppbuf[rp_raddr[5:0]];
        ct_rdata <= ctildebuf[ct_raddr[5:0]];
        sig_rdata <= sigbuf[sig_raddr];
    end

    // shake
    reg sh_start, sh_mode256; reg [15:0] sh_msglen, sh_outlen;
    wire sh_busy, sh_done; reg sh_we; reg [12:0] sh_waddr; reg [7:0] sh_wdata;
    reg [12:0] sh_oraddr; wire [7:0] sh_ordata;
    shake #(.MSG_MAX(6144), .OUT_MAX(256), .AW(13)) u_shake (
        .clk(clk),.rst_n(rst_n),.mode256(sh_mode256),.msg_len(sh_msglen),.out_len(sh_outlen),
        .start(sh_start),.busy(sh_busy),.done(sh_done),
        .msg_we(sh_we),.msg_waddr(sh_waddr),.msg_wdata(sh_wdata),
        .out_raddr(sh_oraddr),.out_rdata(sh_ordata));

    // ntt
    reg nt_start; reg [1:0] nt_op; wire nt_busy, nt_done;
    reg nt_awe; reg [7:0] nt_awaddr; reg signed [31:0] nt_awdata;
    reg [7:0] nt_araddr; wire signed [31:0] nt_ardata;
    reg nt_bwe; reg [7:0] nt_bwaddr; reg signed [31:0] nt_bwdata;
    mldsa_ntt u_ntt (
        .clk(clk),.rst_n(rst_n),.start(nt_start),.op(nt_op),.busy(nt_busy),.done(nt_done),
        .a_we(nt_awe),.a_waddr(nt_awaddr),.a_wdata(nt_awdata),.a_raddr(nt_araddr),.a_rdata(nt_ardata),
        .b_we(nt_bwe),.b_waddr(nt_bwaddr),.b_wdata(nt_bwdata));

    // pack (unpack s1/s2/t0)
    reg pk_start, pk_dir; reg [2:0] pk_ptype; wire pk_busy, pk_pdone; wire [15:0] pk_nbytes;
    reg pk_pwe; reg [7:0] pk_pwaddr; reg signed [31:0] pk_pwdata;
    reg [7:0] pk_praddr; wire signed [31:0] pk_prdata;
    reg pk_bwe; reg [9:0] pk_bwaddr; reg [7:0] pk_bwdata;
    reg [9:0] pk_braddr; wire [7:0] pk_brdata;
    mldsa_pack u_pack (
        .clk(clk),.rst_n(rst_n),.start(pk_start),.dir(pk_dir),.ptype(pk_ptype),
        .eta4(eta4),.g1_20(g1_20),.g2_32(g2_32),.busy(pk_busy),.done(pk_pdone),.nbytes(pk_nbytes),
        .p_we(pk_pwe),.p_waddr(pk_pwaddr),.p_wdata(pk_pwdata),.p_raddr(pk_praddr),.p_rdata(pk_prdata),
        .b_we(pk_bwe),.b_waddr(pk_bwaddr),.b_wdata(pk_bwdata),.b_raddr(pk_braddr),.b_rdata(pk_brdata));

    // sampler (ExpandMask, ExpandA, SampleInBall)
    reg sm_start; reg [1:0] sm_mode; reg [15:0] sm_inlen; wire sm_busy, sm_done;
    reg sm_we; reg [11:0] sm_waddr; reg [7:0] sm_wdata;
    reg [7:0] sm_craddr; wire signed [31:0] sm_crdata;
    mldsa_sample u_sample (
        .clk(clk),.rst_n(rst_n),.start(sm_start),.mode(sm_mode),
        .eta4(eta4),.g1_20(g1_20),.tau(tau),
        .in_we(sm_we),.in_waddr(sm_waddr),.in_wdata(sm_wdata),.in_len(sm_inlen),
        .c_raddr(sm_craddr),.c_rdata(sm_crdata),.busy(sm_busy),.done(sm_done));

    // round (decompose / makehint)
    reg rd_start; reg [1:0] rd_op; wire rd_busy, rd_done;
    reg rd_awe; reg [7:0] rd_awaddr; reg signed [31:0] rd_awdata;
    reg [7:0] rd_araddr; wire signed [31:0] rd_ardata;
    reg [7:0] rd_braddr2; wire signed [31:0] rd_brdata;
    reg rd_bwe; reg [7:0] rd_bwaddr; reg signed [31:0] rd_bwdata;
    mldsa_round u_round (
        .clk(clk),.rst_n(rst_n),.start(rd_start),.op(rd_op),.g2_32(g2_32),
        .busy(rd_busy),.done(rd_done),
        .a_we(rd_awe),.a_waddr(rd_awaddr),.a_wdata(rd_awdata),.a_raddr(rd_araddr),.a_rdata(rd_ardata),
        .b_we(rd_bwe),.b_waddr(rd_bwaddr),.b_wdata(rd_bwdata),.b_raddr(rd_braddr2),.b_rdata(rd_brdata));

    reg [7:0] w1buf [0:1023];
    reg [7:0] ctildebuf [0:63];
    reg [7:0] sigbuf [0:4895];
    reg [15:0] kappa; reg [12:0] w1off; reg [5:0] jc;
    reg bad; reg [8:0] hwt; reg [12:0] hidx;   // reject flag, hint weight, hint pack index
    wire [12:0] zbytes = g1_20 ? 13'd640 : 13'd576;
    reg  [12:0] sigzbase, sighbase;

    reg [7:0] aibyte;   // A sample input rho||jc||p
    always @(*) begin
        if (a < 13'd32)       aibyte = rhobuf[a[4:0]];
        else if (a == 13'd32) aibyte = {2'd0, jc};
        else                  aibyte = {2'd0, p};
    end
    function signed [31:0] canon; input signed [31:0] v; begin canon=(v<0)?v+Q:v; end endfunction

    reg [12:0] a; reg [8:0] cc; wire [8:0] ccm2 = cc-9'd2; wire [12:0] am2 = a-13'd2;
    reg [5:0] p;
    wire [12:0] eb = eta4 ? 13'd128 : 13'd96;
    reg [12:0] s1off, s2off, t0off;      // sk section offsets
    reg [1:0] sec;                       // 0=s1,1=s2,2=t0
    wire [5:0] sh_base = (sec==2'd0)? 6'd0 : (sec==2'd1)? 6'd8 : 6'd16;  // dest hat region

    localparam [7:0]
      IDLE=0, HDR=1,
      DS_LD=2, DS_GO=3, DS_WT=4, DS_RD=5, DN_LD=6, DN_GO=7, DN_WT=8, DN_RD=9, DS_NX=10,
      MU_WR=11, MU_GO=12, MU_WT=13, MU_CP=14,
      RP_WR=15, RP_GO=16, RP_WT=17, RP_CP=18,
      EM_WR=20,EM_GO=21,EM_WT=22,EM_CP=23,NY_LD=24,NY_GO=25,NY_WT=26,NY_RD=27,EM_NX=28,
      MM_AWR=29,MM_AGO=30,MM_AWT=31,MM_ASTR=32,MM_BLD=33,MM_PWGO=34,MM_PWWT=35,MM_ACC=36,MM_JNX=37,
      MW_LD=38,MW_GO=39,MW_WT=40,MW_RD=41,
      DW_LD=42,DW_GO=43,DW_WT=44,DW_RD=45,WP_LD=46,WP_GO=47,WP_WT=48,WP_CP=49,MM_INX=50,
      CT_WR=51,CT_GO=52,CT_WT=53,CT_CP=54,
      SC_WR=55,SC_GO=56,SC_WT=57,SC_CP=58, NC_LD=59,NC_GO=60,NC_WT=61,NC_RD=62,
      CS1_LDA=63,CS1_LDB=64,CS1_PW=65,CS1_PWWT=66,CS1_IGO=67,CS1_IWT=68,CS1_RD=69,CS1_NX=70,
      CS2_LDA=71,CS2_LDB=72,CS2_PW=73,CS2_PWWT=74,CS2_IGO=75,CS2_IWT=76,CS2_RD=77,
      R0_LD=78,R0_GO=79,R0_WT=80,R0_RD=81,CS2_NX=82,
      CT0_LDA=83,CT0_LDB=84,CT0_PW=85,CT0_PWWT=86,CT0_IGO=87,CT0_IWT=88,CT0_RD=89,
      MH_LDA=90,MH_LDB=91,MH_GO=92,MH_WT=93,MH_RD=94,CT0_NX=95,
      CHK=96, REJECT=97, SE_CT=98,
      SE_ZLD=99,SE_ZGO=100,SE_ZWT=101,SE_ZCP=102,SE_ZNX=103,
      HP_CLR=104,HP_C=105,HP_BND=106,HP_NX=107, SG_DONE=108;
    reg [7:0] st;
    reg [5:0] polycnt;                   // polys in current section
    wire [5:0] seccnt = (sec==2'd0)? {2'd0,ll} : {2'd0,kk};
    wire [12:0] secbytes = (sec==2'd2)? 13'd416 : eb;
    wire [2:0]  secptype = (sec==2'd2)? 3'd1 : 3'd2;
    wire [12:0] secbase  = (sec==2'd0)? s1off : (sec==2'd1)? s2off : t0off;

    always @(posedge clk) begin
        if (!rst_n) begin
            st<=IDLE; busy<=0; done<=0;
            sh_start<=0; nt_start<=0; pk_start<=0; sm_start<=0; rd_start<=0;
            sh_we<=0; nt_awe<=0; nt_bwe<=0; pk_pwe<=0; pk_bwe<=0; sm_we<=0; rd_awe<=0; rd_bwe<=0;
        end else begin
            done<=0; sh_start<=0; nt_start<=0; pk_start<=0; sm_start<=0; rd_start<=0;
            sh_we<=0; nt_awe<=0; nt_bwe<=0; pk_pwe<=0; pk_bwe<=0; sm_we<=0; rd_awe<=0; rd_bwe<=0;
            case (st)
            IDLE: if (start) begin
                busy<=1;
                s1off <= 13'd128;
                s2off <= 13'd128 + {2'd0,ll}*eb;
                t0off <= 13'd128 + ({2'd0,ll}+{2'd0,kk})*eb;
                a<=0; st<=HDR;
            end
            HDR: begin
                if (a<13'd32)      rhobuf[a[4:0]]<=skbuf[a[11:0]];
                else if (a<13'd64) Kbuf[a[4:0]]  <=skbuf[a[11:0]];
                else               trbuf[a[5:0]] <=skbuf[a[11:0]];
                if (a==13'd127) begin sec<=0; polycnt<=0; a<=0; st<=DS_LD; end
                else a<=a+13'd1;
            end

            // ---- unpack section poly `polycnt` ----
            DS_LD: begin pk_bwe<=1; pk_bwaddr<=a[9:0];
                         pk_bwdata<=skbuf[secbase + {1'd0,polycnt}*secbytes + a];
                         if (a==secbytes[9:0]-10'd1) begin a<=0; st<=DS_GO; end else a<=a+13'd1; end
            DS_GO: begin pk_dir<=1; pk_ptype<=secptype; pk_start<=1; st<=DS_WT; end
            DS_WT: if (pk_pdone) begin cc<=0; st<=DS_RD; end
            DS_RD: begin pk_praddr<=cc[7:0];
                         if (cc>=9'd2) svec[{sh_base+polycnt,ccm2[7:0]}]<=pk_prdata;
                         if (cc==9'd257) begin cc<=0; st<=DN_LD; end else cc<=cc+9'd1; end
            // ---- NTT that poly in place ----
            DN_LD: begin nt_awe<=1; nt_awaddr<=cc[7:0]; nt_awdata<=svec[{sh_base+polycnt,cc[7:0]}];
                         if (cc==9'd255) begin cc<=0; st<=DN_GO; end else cc<=cc+9'd1; end
            DN_GO: begin nt_op<=2'd0; nt_start<=1; st<=DN_WT; end
            DN_WT: if (nt_done) begin cc<=0; st<=DN_RD; end
            DN_RD: begin nt_araddr<=cc[7:0];
                         if (cc>=9'd2) svec[{sh_base+polycnt,ccm2[7:0]}]<=nt_ardata;
                         if (cc==9'd257) st<=DS_NX; else cc<=cc+9'd1; end
            DS_NX: if (polycnt==seccnt-6'd1) begin
                         if (sec==2'd2) begin a<=0; st<=MU_WR; end
                         else begin sec<=sec+2'd1; polycnt<=0; a<=0; st<=DS_LD; end
                   end else begin polycnt<=polycnt+6'd1; a<=0; st<=DS_LD; end

            // ---- mu = H(tr || msg) ----
            MU_WR: begin sh_we<=1; sh_waddr<=a;
                         sh_wdata<=(a<13'd64)? trbuf[a[5:0]] : msgbuf[a-13'd64];
                         if (a==13'd64+msglen-13'd1) st<=MU_GO; else a<=a+13'd1; end
            MU_GO: begin sh_mode256<=1; sh_msglen<=13'd64+msglen; sh_outlen<=16'd64; sh_start<=1; st<=MU_WT; end
            MU_WT: if (sh_done) begin a<=0; st<=MU_CP; end
            MU_CP: begin sh_oraddr<=a; if (a>=13'd2) mubuf[am2[5:0]]<=sh_ordata;
                         if (a==13'd65) begin a<=0; st<=RP_WR; end else a<=a+13'd1; end

            // ---- rhopp = H(K || rnd(32 zeros) || mu) ----
            RP_WR: begin sh_we<=1; sh_waddr<=a;
                         sh_wdata<=(a<13'd32)? Kbuf[a[4:0]] :
                                   (a<13'd64)? 8'd0 : mubuf[a[5:0]];  // a in [64,128): a[5:0]=a-64
                         if (a==13'd127) st<=RP_GO; else a<=a+13'd1; end
            RP_GO: begin sh_mode256<=1; sh_msglen<=16'd128; sh_outlen<=16'd64; sh_start<=1; st<=RP_WT; end
            RP_WT: if (sh_done) begin a<=0; st<=RP_CP; end
            RP_CP: begin sh_oraddr<=a; if (a>=13'd2) rhoppbuf[am2[5:0]]<=sh_ordata;
                         if (a==13'd65) begin kappa<=0; jc<=0; a<=0; st<=EM_WR; end else a<=a+13'd1; end

            // ============ signing loop (one iteration; kappa fixed) ============
            // ---- y[jc] = ExpandMask(rhopp, kappa+jc) ----
            EM_WR: begin sm_we<=1; sm_waddr<=a[11:0];
                         sm_wdata<=(a<13'd64)? rhoppbuf[a[5:0]] :
                                   (a==13'd64)? (kappa[7:0]+{2'd0,jc}) : kappa[15:8];
                         if (a==13'd65) st<=EM_GO; else a<=a+13'd1; end
            EM_GO: begin sm_mode<=2'd2; sm_inlen<=16'd66; sm_start<=1; st<=EM_WT; end
            EM_WT: if (sm_done) begin cc<=0; st<=EM_CP; end
            EM_CP: begin sm_craddr<=cc[7:0];
                         if (cc>=9'd2) svec[{6'd24+jc,ccm2[7:0]}]<=sm_crdata;
                         if (cc==9'd257) begin cc<=0; st<=NY_LD; end else cc<=cc+9'd1; end
            NY_LD: begin nt_awe<=1; nt_awaddr<=cc[7:0]; nt_awdata<=svec[{6'd24+jc,cc[7:0]}];
                         if (cc==9'd255) begin cc<=0; st<=NY_GO; end else cc<=cc+9'd1; end
            NY_GO: begin nt_op<=2'd0; nt_start<=1; st<=NY_WT; end
            NY_WT: if (nt_done) begin cc<=0; st<=NY_RD; end
            NY_RD: begin nt_araddr<=cc[7:0];
                         if (cc>=9'd2) svec[{6'd32+jc,ccm2[7:0]}]<=nt_ardata;
                         if (cc==9'd257) st<=EM_NX; else cc<=cc+9'd1; end
            EM_NX: if (jc==ll-6'd1) begin p<=0; jc<=0; a<=0; w1off<=0; st<=MM_AWR; end
                   else begin jc<=jc+6'd1; a<=0; st<=EM_WR; end

            // ---- w[p] = invNTT(sum_jc A[p][jc] o yhat[jc]) ----
            MM_AWR: begin sm_we<=1; sm_waddr<=a[11:0]; sm_wdata<=aibyte;
                          if (a==13'd33) st<=MM_AGO; else a<=a+13'd1; end
            MM_AGO: begin sm_mode<=2'd0; sm_inlen<=16'd34; sm_start<=1; st<=MM_AWT; end
            MM_AWT: if (sm_done) begin cc<=0; st<=MM_ASTR; end
            MM_ASTR: begin sm_craddr<=cc[7:0];
                           if (cc>=9'd2) begin nt_awe<=1; nt_awaddr<=ccm2[7:0]; nt_awdata<=sm_crdata; end
                           if (cc==9'd257) begin cc<=0; st<=MM_BLD; end else cc<=cc+9'd1; end
            MM_BLD: begin nt_bwe<=1; nt_bwaddr<=cc[7:0]; nt_bwdata<=svec[{6'd32+jc,cc[7:0]}];
                          if (cc==9'd255) begin cc<=0; st<=MM_PWGO; end else cc<=cc+9'd1; end
            MM_PWGO: begin nt_op<=2'd2; nt_start<=1; st<=MM_PWWT; end
            MM_PWWT: if (nt_done) begin cc<=0; st<=MM_ACC; end
            MM_ACC: begin nt_araddr<=cc[7:0];
                          if (cc>=9'd2) begin : accb
                              reg signed [31:0] pr,s; pr=nt_ardata;
                              if (jc==0) svec[{6'd48,ccm2[7:0]}]<=canon(pr);
                              else begin s=svec[{6'd48,ccm2[7:0]}]+pr;
                                         if(s>=Q)s=s-Q; if(s<0)s=s+Q; svec[{6'd48,ccm2[7:0]}]<=s; end
                          end
                          if (cc==9'd257) st<=MM_JNX; else cc<=cc+9'd1; end
            MM_JNX: if (jc==ll-6'd1) begin cc<=0; st<=MW_LD; end
                    else begin jc<=jc+6'd1; a<=0; st<=MM_AWR; end
            MW_LD: begin nt_awe<=1; nt_awaddr<=cc[7:0]; nt_awdata<=svec[{6'd48,cc[7:0]}];
                         if (cc==9'd255) begin cc<=0; st<=MW_GO; end else cc<=cc+9'd1; end
            MW_GO: begin nt_op<=2'd1; nt_start<=1; st<=MW_WT; end
            MW_WT: if (nt_done) begin cc<=0; st<=MW_RD; end
            MW_RD: begin nt_araddr<=cc[7:0];
                         if (cc>=9'd2) svec[{6'd40+p,ccm2[7:0]}]<=canon(nt_ardata);
                         if (cc==9'd257) begin cc<=0; st<=DW_LD; end else cc<=cc+9'd1; end
            // ---- w1[p] = HighBits(w[p]) ; pack into w1buf ----
            DW_LD: begin rd_awe<=1; rd_awaddr<=cc[7:0]; rd_awdata<=svec[{6'd40+p,cc[7:0]}];
                         if (cc==9'd255) begin cc<=0; st<=DW_GO; end else cc<=cc+9'd1; end
            DW_GO: begin rd_op<=2'd1; rd_start<=1; st<=DW_WT; end
            DW_WT: if (rd_done) begin cc<=0; st<=DW_RD; end
            DW_RD: begin rd_araddr<=cc[7:0];
                         if (cc>=9'd2) svec[{6'd61,ccm2[7:0]}]<=rd_ardata;   // w1 scratch @61
                         if (cc==9'd257) begin cc<=0; st<=WP_LD; end else cc<=cc+9'd1; end
            WP_LD: begin pk_pwe<=1; pk_pwaddr<=cc[7:0]; pk_pwdata<=svec[{6'd61,cc[7:0]}];
                         if (cc==9'd255) begin cc<=0; st<=WP_GO; end else cc<=cc+9'd1; end
            WP_GO: begin pk_dir<=0; pk_ptype<=3'd4; pk_start<=1; st<=WP_WT; end
            WP_WT: if (pk_pdone) begin a<=0; st<=WP_CP; end
            WP_CP: begin pk_braddr<=a[9:0];
                         if (a>=13'd2) w1buf[w1off+am2]<=pk_brdata;
                         if (a==pk_nbytes[12:0]+13'd1) begin w1off<=w1off+pk_nbytes[12:0]; st<=MM_INX; end
                         else a<=a+13'd1; end
            MM_INX: if (p==kk-6'd1) begin a<=0; st<=CT_WR; end
                    else begin p<=p+6'd1; jc<=0; cc<=0; a<=0; st<=MM_AWR; end

            // ---- ctilde = H(mu || w1Encode) ----
            CT_WR: begin sh_we<=1; sh_waddr<=a;
                         sh_wdata<=(a<13'd64)? mubuf[a[5:0]] : w1buf[a-13'd64];
                         if (a==13'd64+w1off-13'd1) st<=CT_GO; else a<=a+13'd1; end
            CT_GO: begin sh_mode256<=1; sh_msglen<=13'd64+w1off; sh_outlen<={8'd0,ctb}; sh_start<=1; st<=CT_WT; end
            CT_WT: if (sh_done) begin a<=0; st<=CT_CP; end
            CT_CP: begin sh_oraddr<=a;
                         if (a>=13'd2) begin ctildebuf[am2[5:0]]<=sh_ordata; sigbuf[am2]<=sh_ordata; end
                         if (a=={5'd0,ctb}+13'd1) begin
                             sigzbase<={5'd0,ctb}; sighbase<={5'd0,ctb}+{2'd0,ll}*zbytes;
                             a<=0; st<=SC_WR;
                         end else a<=a+13'd1; end

            // ---- c = SampleInBall(ctilde) ; chat = NTT(c) ----
            SC_WR: begin sm_we<=1; sm_waddr<=a[11:0]; sm_wdata<=ctildebuf[a[5:0]];
                         if (a=={5'd0,ctb}-13'd1) st<=SC_GO; else a<=a+13'd1; end
            SC_GO: begin sm_mode<=2'd3; sm_inlen<={5'd0,ctb}; sm_start<=1; st<=SC_WT; end
            SC_WT: if (sm_done) begin cc<=0; st<=SC_CP; end
            SC_CP: begin sm_craddr<=cc[7:0];
                         if (cc>=9'd2) svec[{6'd49,ccm2[7:0]}]<=sm_crdata;
                         if (cc==9'd257) begin cc<=0; st<=NC_LD; end else cc<=cc+9'd1; end
            NC_LD: begin nt_awe<=1; nt_awaddr<=cc[7:0]; nt_awdata<=svec[{6'd49,cc[7:0]}];
                         if (cc==9'd255) begin cc<=0; st<=NC_GO; end else cc<=cc+9'd1; end
            NC_GO: begin nt_op<=2'd0; nt_start<=1; st<=NC_WT; end
            NC_WT: if (nt_done) begin cc<=0; st<=NC_RD; end
            NC_RD: begin nt_araddr<=cc[7:0];
                         if (cc>=9'd2) svec[{6'd50,ccm2[7:0]}]<=nt_ardata;
                         if (cc==9'd257) begin jc<=0; bad<=0; cc<=0; st<=CS1_LDA; end else cc<=cc+9'd1; end

            // ---- z[jc] = y[jc] + invNTT(chat o s1hat[jc]) ; norm-check ----
            CS1_LDA: begin nt_awe<=1; nt_awaddr<=cc[7:0]; nt_awdata<=svec[{6'd50,cc[7:0]}];
                           if (cc==9'd255) begin cc<=0; st<=CS1_LDB; end else cc<=cc+9'd1; end
            CS1_LDB: begin nt_bwe<=1; nt_bwaddr<=cc[7:0]; nt_bwdata<=svec[{6'd0+jc,cc[7:0]}];
                           if (cc==9'd255) begin cc<=0; st<=CS1_PW; end else cc<=cc+9'd1; end
            CS1_PW: begin nt_op<=2'd2; nt_start<=1; st<=CS1_PWWT; end
            CS1_PWWT: if (nt_done) begin cc<=0; st<=CS1_IGO; end
            CS1_IGO: begin nt_op<=2'd1; nt_start<=1; st<=CS1_IWT; end
            CS1_IWT: if (nt_done) begin cc<=0; st<=CS1_RD; end
            CS1_RD: begin nt_araddr<=cc[7:0];
                         if (cc>=9'd2) begin : z_blk
                             reg signed [31:0] zt; reg [22:0] av;
                             zt = svec[{6'd24+jc,ccm2[7:0]}] + canon(nt_ardata);
                             if (zt>=Q) zt=zt-Q; if (zt<0) zt=zt+Q;
                             if (zt > (Q>>>1)) zt = zt - Q;      // centered
                             svec[{6'd44+jc,ccm2[7:0]}] <= zt;
                             av = zt[31]? (-zt) : zt;
                             if (av >= zbound) bad<=1;
                         end
                         if (cc==9'd257) st<=CS1_NX; else cc<=cc+9'd1; end
            CS1_NX: if (jc==ll-6'd1) begin p<=0; cc<=0; st<=CS2_LDA; end
                    else begin jc<=jc+6'd1; cc<=0; st<=CS1_LDA; end

            // ---- w_cs2[p] = w[p] - invNTT(chat o s2hat[p]) ; r0 = LowBits ; norm-check ----
            CS2_LDA: begin nt_awe<=1; nt_awaddr<=cc[7:0]; nt_awdata<=svec[{6'd50,cc[7:0]}];
                           if (cc==9'd255) begin cc<=0; st<=CS2_LDB; end else cc<=cc+9'd1; end
            CS2_LDB: begin nt_bwe<=1; nt_bwaddr<=cc[7:0]; nt_bwdata<=svec[{6'd8+p,cc[7:0]}];
                           if (cc==9'd255) begin cc<=0; st<=CS2_PW; end else cc<=cc+9'd1; end
            CS2_PW: begin nt_op<=2'd2; nt_start<=1; st<=CS2_PWWT; end
            CS2_PWWT: if (nt_done) begin cc<=0; st<=CS2_IGO; end
            CS2_IGO: begin nt_op<=2'd1; nt_start<=1; st<=CS2_IWT; end
            CS2_IWT: if (nt_done) begin cc<=0; st<=CS2_RD; end
            CS2_RD: begin nt_araddr<=cc[7:0];
                         if (cc>=9'd2) begin : wcs2_blk
                             reg signed [31:0] wt;
                             wt = svec[{6'd40+p,ccm2[7:0]}] - canon(nt_ardata);
                             if (wt<0) wt=wt+Q;
                             svec[{6'd52+p,ccm2[7:0]}] <= wt;
                         end
                         if (cc==9'd257) begin cc<=0; st<=R0_LD; end else cc<=cc+9'd1; end
            R0_LD: begin rd_awe<=1; rd_awaddr<=cc[7:0]; rd_awdata<=svec[{6'd52+p,cc[7:0]}];
                         if (cc==9'd255) begin cc<=0; st<=R0_GO; end else cc<=cc+9'd1; end
            R0_GO: begin rd_op<=2'd1; rd_start<=1; st<=R0_WT; end
            R0_WT: if (rd_done) begin cc<=0; st<=R0_RD; end
            R0_RD: begin rd_braddr2<=cc[7:0];
                         if (cc>=9'd2) begin : r0_blk
                             reg signed [31:0] r0v; reg [22:0] av;
                             r0v = rd_brdata; av = r0v[31]? (-r0v) : r0v;
                             if (av >= r0bound) bad<=1;
                         end
                         if (cc==9'd257) st<=CS2_NX; else cc<=cc+9'd1; end
            CS2_NX: if (p==kk-6'd1) begin p<=0; cc<=0; st<=CT0_LDA; end
                    else begin p<=p+6'd1; cc<=0; st<=CS2_LDA; end

            // ---- ct0[p] = invNTT(chat o t0hat[p]) ; h = MakeHint ; norm/weight ----
            CT0_LDA: begin nt_awe<=1; nt_awaddr<=cc[7:0]; nt_awdata<=svec[{6'd50,cc[7:0]}];
                           if (cc==9'd255) begin cc<=0; st<=CT0_LDB; end else cc<=cc+9'd1; end
            CT0_LDB: begin nt_bwe<=1; nt_bwaddr<=cc[7:0]; nt_bwdata<=svec[{6'd16+p,cc[7:0]}];
                           if (cc==9'd255) begin cc<=0; st<=CT0_PW; end else cc<=cc+9'd1; end
            CT0_PW: begin nt_op<=2'd2; nt_start<=1; st<=CT0_PWWT; end
            CT0_PWWT: if (nt_done) begin cc<=0; st<=CT0_IGO; end
            CT0_IGO: begin nt_op<=2'd1; nt_start<=1; st<=CT0_IWT; end
            CT0_IWT: if (nt_done) begin cc<=0; st<=CT0_RD; end
            CT0_RD: begin nt_araddr<=cc[7:0];
                         if (cc>=9'd2) begin : ct0_blk
                             reg signed [31:0] cv; reg [22:0] av;
                             cv = canon(nt_ardata); svec[{6'd56+p,ccm2[7:0]}] <= cv;
                             av = (cv > (Q>>>1)) ? (Q-cv) : cv;      // |center(ct0)|
                             if (av >= ct0bound) bad<=1;
                         end
                         if (cc==9'd257) begin cc<=0; if (p==0) hwt<=0; st<=MH_LDA; end else cc<=cc+9'd1; end
            MH_LDA: begin : mh_a
                         reg signed [31:0] wc, c0, r;
                         wc = svec[{6'd52+p,cc[7:0]}]; c0 = svec[{6'd56+p,cc[7:0]}];
                         r = wc + c0; if (r>=Q) r=r-Q;
                         rd_awe<=1; rd_awaddr<=cc[7:0]; rd_awdata<=r;
                         if (cc==9'd255) begin cc<=0; st<=MH_LDB; end else cc<=cc+9'd1; end
            MH_LDB: begin : mh_b
                         reg signed [31:0] c0, z;
                         c0 = svec[{6'd56+p,cc[7:0]}]; z = (c0==0)?32'sd0:(Q-c0);   // -ct0 mod q
                         rd_bwe<=1; rd_bwaddr<=cc[7:0]; rd_bwdata<=z;
                         if (cc==9'd255) begin cc<=0; st<=MH_GO; end else cc<=cc+9'd1; end
            MH_GO: begin rd_op<=2'd2; rd_start<=1; st<=MH_WT; end
            MH_WT: if (rd_done) begin cc<=0; st<=MH_RD; end
            MH_RD: begin rd_araddr<=cc[7:0];
                         if (cc>=9'd2) begin
                             svec[{6'd4+p,ccm2[7:0]}] <= rd_ardata;    // h[p] @ 4..7
                             if (rd_ardata!==32'sd0) hwt<=hwt+9'd1;
                         end
                         if (cc==9'd257) st<=CT0_NX; else cc<=cc+9'd1; end
            CT0_NX: if (p==kk-6'd1) st<=CHK;
                    else begin p<=p+6'd1; cc<=0; st<=CT0_LDA; end

            CHK: begin
                if (hwt > {1'd0,omega}) bad<=1;
                st<=REJECT;   // routes to encode or retry
            end
            REJECT: begin
                if (bad) begin kappa<=kappa+{12'd0,ll}; jc<=0; a<=0; st<=EM_WR; end
                else begin p<=0; jc<=0; st<=SE_CT; end
            end

            // ---- signature encode: ctilde already in sigbuf[0..ctb-1]; pack z; hint pack ----
            SE_CT: begin jc<=0; st<=SE_ZLD; end
            SE_ZLD: begin pk_pwe<=1; pk_pwaddr<=cc[7:0]; pk_pwdata<=svec[{6'd44+jc,cc[7:0]}];
                          if (cc==9'd255) begin cc<=0; st<=SE_ZGO; end else cc<=cc+9'd1; end
            SE_ZGO: begin pk_dir<=0; pk_ptype<=3'd3; pk_start<=1; st<=SE_ZWT; end
            SE_ZWT: if (pk_pdone) begin a<=0; st<=SE_ZCP; end
            SE_ZCP: begin pk_braddr<=a[9:0];
                          if (a>=13'd2) sigbuf[sigzbase+{2'd0,jc}*zbytes+am2]<=pk_brdata;
                          if (a==zbytes+13'd1) st<=SE_ZNX; else a<=a+13'd1; end
            SE_ZNX: if (jc==ll-6'd1) begin p<=0; a<=0; hidx<=0; st<=HP_CLR; end
                    else begin jc<=jc+6'd1; cc<=0; st<=SE_ZLD; end

            // ---- hint pack: positions then cumulative boundary bytes ----
            HP_CLR: begin sigbuf[sighbase+a]<=8'd0;              // clear omega+k bytes
                          if (a=={5'd0,omega}+{2'd0,kk}-13'd1) begin p<=0; cc<=0; hidx<=0; a<=0; st<=HP_C; end
                          else a<=a+13'd1; end
            HP_C: begin
                     if (svec[{6'd4+p,cc[7:0]}]!==32'sd0) begin
                         sigbuf[sighbase+hidx]<=cc[7:0]; hidx<=hidx+13'd1;
                     end
                     if (cc==9'd255) st<=HP_BND; else cc<=cc+9'd1;
                  end
            HP_BND: begin sigbuf[sighbase+{5'd0,omega}+{2'd0,p}]<=hidx[7:0]; st<=HP_NX; end
            HP_NX: if (p==kk-6'd1) begin siglen<=sighbase+{5'd0,omega}+{2'd0,kk}; st<=SG_DONE; end
                   else begin p<=p+6'd1; cc<=0; st<=HP_C; end

            SG_DONE: begin done<=1; busy<=0; st<=IDLE; end
            default: st<=IDLE;
            endcase
        end
    end
endmodule
`default_nettype wire
