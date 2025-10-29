const axios = require("axios");
let intervalHandles = {};

module.exports = function(RED) {
    function PiHoleNode(config) {
        RED.nodes.createNode(this, config);
        const node = this;
        node.config = config;
        node.status({fill:"grey",shape:"ring",text:"initializing"});

        // Use credential for password if present
        if (node.credentials && node.credentials.password) {
            config.piPassword = node.credentials.password;
        }

        // Protocol support (http/https)
        node.protocol = config.protocol || 'http';

        // State
        node.sid = null;
        node.csrf = null;
        node.disableEndTime = null;
        node.sessionValid = false;
        node.pollingInterval = parseInt(config.pollingInterval) || 10;
        node.timer = null;

        // Helper: redact sensitive info
        function redact(obj) {
            if (!config.redactSensitiveInfo) return obj;
            let o = {...obj};
            if (o.piPassword) o.piPassword = '[REDACTED]';
            return o;
        }

        // Helper: log debug
        function logDebug(msg) {
            if (config.isDebug) node.log(msg);
        }

        // Helper: update node status
        function setStatus(state, text) {
            let color = 'grey', shape = 'ring';
            if (state === 'online') { color = 'green'; shape = 'dot'; }
            else if (state === 'blocking-off') { color = 'yellow'; shape = 'dot'; }
            else if (state === 'offline') { color = 'red'; shape = 'ring'; }
            else if (state === 'auth') { color = 'yellow'; shape = 'dot'; }
            else if (state === 'error') { color = 'red'; shape = 'dot'; }
            node.status({fill: color, shape: shape, text: text});
        }

        // Authenticate with Pi-hole API
        async function authenticate() {
            if (!config.piPassword) {
                setStatus('error', 'No password');
                node.sessionValid = false;
                return;
            }
            setStatus('auth', 'authenticating...');
            try {
                const res = await axios.post(`${node.protocol}://${config.deviceIP}:${config.devicePort}/api/auth`, { password: config.piPassword.trim() }, { timeout: 5000 });
                if (res.data && res.data.session && res.data.session.valid && res.data.session.sid) {
                    node.sid = res.data.session.sid;
                    node.csrf = res.data.session.csrf;
                    node.sessionValid = true;
                    setStatus('online', 'Authenticated');
                    logDebug('Authenticated. SID: ' + node.sid);
                } else {
                    node.sid = null;
                    node.csrf = null;
                    node.sessionValid = false;
                    setStatus('error', 'Auth failed');
                }
            } catch (e) {
                node.sid = null;
                node.csrf = null;
                node.sessionValid = false;
                setStatus('error', 'Auth error');
                logDebug('Auth error: ' + e.message);
            }
        }

        // Poll Pi-hole status
        // Helper: sanitize node name for variable
        function sanitizeName(name) {
            return (name || '').replace(/[^a-zA-Z0-9_]/g, '_');
        }

        async function poll() {
            if (!node.sessionValid) {
                await authenticate();
                if (!node.sessionValid) return;
            }
            try {
                const headers = {
                    'Content-Type': 'application/json',
                    'X-FTL-SID': node.sid,
                    'X-FTL-CSRF': node.csrf
                };
                const res = await axios.get(`${node.protocol}://${config.deviceIP}:${config.devicePort}/api/dns/blocking`, { headers, timeout: 5000 });
                if (res.data && typeof res.data.blocking !== 'undefined') {
                    const blocking = res.data.blocking;
                    const switchState = (blocking === 'enabled' || blocking === true) ? 'on' : 'off';
                    // Store last state in node context
                    node.context().set('lastSwitchState', switchState);
                    // Output more status details
                    const output = {
                        status: switchState,
                        blockingWillResumeAt: res.data?.blockingWillResumeAt || null,
                        hardwareStatus: res.data?.hardwareStatus || null,
                        serviceStatus: res.data?.serviceStatus || null,
                        raw: res.data
                    };
                    if (switchState === 'on') {
                        setStatus('online', `Blocking: on`);
                    } else {
                        setStatus('blocking-off', `Blocking: off`);
                    }
                    // Set state variable if enabled
                    if (config.setStateVar && config.setStateVar !== 'disabled') {
                        const varName = 'PiHole_' + sanitizeName(config.name || node.id);
                        if (config.setStateVar === 'flow') {
                            node.context().flow.set(varName, switchState);
                        } else if (config.setStateVar === 'global') {
                            node.context().global.set(varName, switchState);
                        }
                    }
                    node.send({ payload: output });
                } else {
                    setStatus('error', 'Unexpected API response');
                    node.send({ payload: { error: 'Unexpected API response', raw: null } });
                }
            } catch (e) {
                setStatus('offline', 'API error');
                logDebug('Poll error: ' + e.message);
                node.send({ payload: { error: e.message, raw: null } });
            }
        }

        // Set up polling interval
        function startPolling() {
            if (intervalHandles[node.id]) clearInterval(intervalHandles[node.id]);
            intervalHandles[node.id] = setInterval(poll, node.pollingInterval * 60 * 1000);
            poll(); // Initial poll
        }

        // Handle incoming messages (on/off)
        node.on('input', async function(msg) {
            // 5. Retry on session expiry (401)
            async function doRequest(fn) {
                try {
                    return await fn();
                } catch (e) {
                    if (e.response && e.response.status === 401) {
                        // Session expired, re-authenticate and retry
                        await authenticate();
                        if (node.sessionValid) {
                            return await fn();
                        }
                    }
                    throw e;
                }
            }

            if (!node.sessionValid) await authenticate();
            if (!node.sessionValid) return;
            let cmd = (msg && msg.payload && typeof msg.payload === 'string') ? msg.payload.toLowerCase() : null;
            if (!cmd && msg && msg.payload && typeof msg.payload === 'object' && msg.payload.command) {
                cmd = msg.payload.command.toLowerCase();
            }
            if (cmd === 'on' || cmd === 'enable') {
                // Check last state and ignore redundant ON
                const lastSwitchState = node.context().get('lastSwitchState');
                if (lastSwitchState === 'on') {
                    logDebug('Ignoring redundant ON command');
                    return;
                }
                // Enable blocking and cancel any disable timer/state
                node.disableEndTime = null;
                if (node.timer) {
                    clearTimeout(node.timer);
                    node.timer = null;
                }
                try {
                    const headers = {
                        'Content-Type': 'application/json',
                        'X-FTL-SID': node.sid,
                        'X-FTL-CSRF': node.csrf
                    };
                    await doRequest(() => axios.post(`${node.protocol}://${config.deviceIP}:${config.devicePort}/api/dns/blocking`, { blocking: true, sid: node.sid }, { headers, timeout: 5000 }));
                    setStatus('online', 'Blocking: on');
                    poll();
                } catch (e) {
                    setStatus('error', 'Enable error');
                    logDebug('Enable error: ' + e.message);
                    node.send({ payload: { error: e.message, raw: null } });
                }
            } else if (cmd === 'off' || cmd === 'disable') {
                // Check last state and ignore redundant OFF
                const lastSwitchState = node.context().get('lastSwitchState');
                if (lastSwitchState === 'off') {
                    logDebug('Ignoring redundant OFF command');
                    return;
                }
                // Disable blocking
                let disableTime = parseInt(config.disableTime) || 0;
                let payload = { blocking: false, sid: node.sid };
                if (disableTime > 0) payload.timer = disableTime * 60;
                try {
                    const headers = {
                        'Content-Type': 'application/json',
                        'X-FTL-SID': node.sid,
                        'X-FTL-CSRF': node.csrf
                    };
                    await doRequest(() => axios.post(`${node.protocol}://${config.deviceIP}:${config.devicePort}/api/dns/blocking`, payload, { headers, timeout: 5000 }));
                    setStatus('blocking-off', 'Blocking: off');
                    poll();
                    // Schedule a poll 10 seconds after the requested disable time (if set)
                    if (disableTime > 0) {
                        if (node.timer) {
                            clearTimeout(node.timer);
                            node.timer = null;
                        }
                        node.timer = setTimeout(() => {
                            poll();
                            node.timer = null;
                        }, (disableTime * 60 + 10) * 1000);
                        logDebug(`Scheduled status poll in ${(disableTime * 60 + 10)} seconds after disable.`);
                    }
                } catch (e) {
                    setStatus('error', 'Disable error');
                    logDebug('Disable error: ' + e.message);
                    node.send({ payload: { error: e.message, raw: null } });
                }
            } else if (cmd === 'poll' || cmd === 'status') {
                poll();
            } else {
                setStatus('error', 'Unknown command');
                node.send({ payload: { error: 'Unknown command', raw: null } });
            }
        });

        // Start polling on deploy
        startPolling();

        // Cleanup on close
        node.on('close', function() {
            if (intervalHandles[node.id]) clearInterval(intervalHandles[node.id]);
        });
    }
    RED.nodes.registerType("pihole", PiHoleNode, {
        credentials: {
            password: {type: "password"}
        }
    });
};