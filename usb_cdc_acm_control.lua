
local SET_LINE_CODING        = 0x20
local GET_LINE_CODING        = 0x21
local SET_CONTROL_LINE_STATE = 0x22

local control_proto = Proto("cdc_control", "USB CDC Subclass for PSTN Device")

-- Define value strings for a nice display
local vs_stop_bits = { [0] = "1 Stop Bit", [1] = "1.5 Stop Bits", [2] = "2 Stop Bits" }
local vs_parity = { [0] = "None", [1] = "Odd", [2] = "Even", [3] = "Mark", [4] = "Space" }

-- Define shorter strings for the Info column
local info_stop_bits = { [0] = "1", [1] = "1.5", [2] = "2" }
local info_parity = { [0] = "n", [1] = "o", [2] = "e", [3] = "m", [4] = "s" }

local f_dterate = ProtoField.uint32("usbcom.control.line_coding.dterate", "DTE Rate (Baud)", base.DEC)
local f_charformat = ProtoField.uint8("usbcom.control.line_coding.stopbits", "Stop Bits", base.DEC, vs_stop_bits)
local f_paritytype = ProtoField.uint8("usbcom.control.line_coding.parity", "Parity", base.DEC, vs_parity)
local f_databits = ProtoField.uint8("usbcom.control.line_coding.databits", "Data Bits", base.DEC)

local f_dtr = ProtoField.bool("usbcom.control.line_state.dtr", "DTR", 2, nil, 0x01)
local f_rts = ProtoField.bool("usbcom.control.line_state.rts", "RTS", 2, nil, 0x02)

control_proto.fields = {
    f_dterate,
    f_charformat,
    f_paritytype,
    f_databits,

    f_dtr,
    f_rts,
}

local function dissect_line_coding(tvb, pinfo, tree)
    local subtree = tree:add(control_proto, tvb)

    subtree:add_le(f_dterate, tvb(0, 4))    -- Bytes 0-3: dwDTERate
    subtree:add(f_charformat, tvb(4, 1))    -- Byte 4: bCharFormat
    subtree:add(f_paritytype, tvb(5, 1))    -- Byte 5: bParityType
    subtree:add(f_databits, tvb(6, 1))      -- Byte 6: bDataBits

    local p_val = tvb(5,1):uint()
    local s_val = tvb(4,1):uint()
    local parity_str = info_parity[p_val] or "?"
    local stop_str = info_stop_bits[s_val] or "?"

    -- Update the Wireshark "Info" column
    pinfo.cols.info:append(string.format(" (%d %d%s%s)",
        tvb(0,4):le_uint(),
        tvb(6,1):uint(),
        parity_str,
        stop_str
    ))
end

local function dissect_control_line_state(tvb, pinfo, tree)
    local subtree = tree:add(control_proto, tvb)

    subtree:add_le(f_dtr, tvb(0,2))
    subtree:add_le(f_rts, tvb(0,2))

    -- Store the value once to avoid multiple calls
    local value = tvb(0,2):le_uint()
    local dtr_state = (value & 0x01) ~= 0
    local rts_state = (value & 0x02) ~= 0

    -- Use booleans for a cleaner string
    pinfo.cols.info:append(string.format(" (DTR=%s, RTS=%s)",
        tostring(dtr_state), tostring(rts_state)))
end

local f_req_code = Field.new("usbcom.control.request_code")
local f_resp_code = Field.new("usbcom.control.response_code")

local f_value = Field.new("usbcom.control.value")
local f_payload = Field.new("usbcom.control.payload")
local f_fragment = Field.new("usb.data_fragment")

function control_proto.dissector(tvb, pinfo, tree)
    -- We need to "extract" the fields Wireshark already dissected
    local field_req_code = f_req_code()
    local field_fragment = f_fragment()

    local field_value = f_value()
    local field_resp_code = f_resp_code()
    local field_payload = f_payload()


    -- If those fields don't exist in this packet, stop.
    if  not (field_req_code and field_fragment) and
        not (field_resp_code and field_payload) and
        not (field_req_code and field_value) then
            return
        end

    local req_code = nil
    local resp_code = nil
    local payload_tvb = nil

    if field_fragment and field_req_code then
        req_code = field_req_code.value
        payload_tvb = field_fragment.tvb
    elseif field_payload and field_resp_code then
        resp_code = field_resp_code.value
        payload_tvb = field_payload.tvb
    elseif field_value and field_req_code then
        req_code = field_req_code.value
        payload_tvb = field_value.tvb
    else
        return
    end

    if req_code == SET_LINE_CODING or resp_code == GET_LINE_CODING then
        if payload_tvb:len() == 7 then
            dissect_line_coding(payload_tvb, pinfo, tree)
        end

    elseif req_code == SET_CONTROL_LINE_STATE then
       if payload_tvb:len() == 2 then
           dissect_control_line_state(payload_tvb, pinfo, tree)
       end


    end
end

register_postdissector(control_proto)
