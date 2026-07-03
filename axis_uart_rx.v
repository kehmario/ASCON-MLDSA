// ============================================================================
// axis_uart_rx.v  -  UART receiver -> AXI-Stream master (one byte per frame)
//
// 8 data bits, no parity, 1 stop bit. CLK_HZ / BAUD must be an integer >= 16.
// A received byte is presented on m_axis_tdata/tvalid for one beat; if the
// consumer is not ready it is held (a subsequent byte arriving before the
// previous is taken is dropped, flagged on `overrun`).
// ============================================================================
`default_nettype none

module axis_uart_rx #(
    parameter integer CLK_HZ = 100_000_000,
    parameter integer BAUD   = 115200
) (
    input  wire       clk,
    input  wire       rst_n,
    input  wire       rx,             // async serial in (idle high)
    output reg  [7:0] m_axis_tdata,
    output reg        m_axis_tvalid,
    input  wire       m_axis_tready,
    output reg        overrun
);
    localparam integer DIV  = CLK_HZ / BAUD;
    localparam integer HALF = DIV / 2;

    // two-flop synchroniser
    reg rx_s0, rx_s1;
    always @(posedge clk) begin
        rx_s0 <= rx;
        rx_s1 <= rx_s0;
    end

    localparam [1:0] IDLE=2'd0, START=2'd1, DATA=2'd2, STOP=2'd3;
    reg [1:0]  st;
    reg [15:0] cnt;
    reg [2:0]  bit_i;
    reg [7:0]  sh;

    always @(posedge clk) begin
        if (!rst_n) begin
            st <= IDLE; cnt <= 0; bit_i <= 0; sh <= 0;
            m_axis_tvalid <= 1'b0; m_axis_tdata <= 8'd0; overrun <= 1'b0;
        end else begin
            // clear tvalid once accepted
            if (m_axis_tvalid && m_axis_tready) m_axis_tvalid <= 1'b0;

            case (st)
            IDLE: begin
                if (!rx_s1) begin           // start bit (falling edge / low)
                    cnt <= HALF[15:0];
                    st  <= START;
                end
            end
            START: begin
                if (cnt == 0) begin
                    if (!rx_s1) begin       // still low at mid-bit: valid start
                        cnt   <= DIV[15:0]-16'd1;
                        bit_i <= 0;
                        st    <= DATA;
                    end else st <= IDLE;     // false start
                end else cnt <= cnt - 16'd1;
            end
            DATA: begin
                if (cnt == 0) begin
                    sh  <= {rx_s1, sh[7:1]};   // LSB first
                    cnt <= DIV[15:0]-16'd1;
                    if (bit_i == 3'd7) st <= STOP;
                    else bit_i <= bit_i + 3'd1;
                end else cnt <= cnt - 16'd1;
            end
            STOP: begin
                if (cnt == 0) begin
                    // sample stop bit; present byte regardless
                    if (m_axis_tvalid && !m_axis_tready) overrun <= 1'b1;
                    m_axis_tdata  <= sh;
                    m_axis_tvalid <= 1'b1;
                    st <= IDLE;
                end else cnt <= cnt - 16'd1;
            end
            default: st <= IDLE;
            endcase
        end
    end
endmodule

`default_nettype wire
