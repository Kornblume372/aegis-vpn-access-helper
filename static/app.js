/* 중앙정밀 원격 유지보수 접속 도우미 화면.
 * 화면에 보이는 접속 값(터널 주소, 서버, 포트, 계정, 연결 시각)은 모두 도우미가 보낸
 * 이벤트에서 온다. 이 파일에 미리 적어 둔 접속 값은 없다. 외부 리소스를 불러오지 않는다. */
(function () {
  'use strict';

  var STAGE_NAMES = { input: '입력 확인', tunnel: '터널 올림', handshake: '핸드셰이크 확인', ssh: 'SSH 로그인', terminal: '터미널' };
  var STATUS_TEXT = { run: '진행 중', ok: '성공', fail: '실패' };
  var MAX_REATTACH = 5;

  function $(id) { return document.getElementById(id); }

  var tokenMeta = document.querySelector('meta[name="aegis-token"]');
  var token = tokenMeta ? tokenMeta.getAttribute('content') : '';

  var form = $('form');
  var accountInput = $('account');
  var passInput = $('passphrase');
  var errorBox = $('error');
  var noticeBox = $('notice');
  var button = $('connect');
  var buttonLabel = $('connect-label');
  var loginBox = $('login');
  var sessionBox = $('session');
  var stagesBox = $('stages');
  var termWrap = $('term-wrap');
  var termBox = $('term');
  var termNote = $('term-note');
  var leaveButton = $('leave');

  var state = 'idle';        // idle → connecting → connected → idle
  var ws = null;
  var gotClosed = false;     // 도우미가 보낸 'closed' 이벤트를 받았다
  var lastFailure = null;    // 실패한 단계의 이벤트
  var reattach = 0;
  var term = null;
  var fit = null;
  var resizeTimer = null;
  var encoder = new TextEncoder();

  function two(n) { return (n < 10 ? '0' : '') + n; }

  function show(box, text) { box.textContent = text; box.hidden = !text; }
  function showError(text) { show(errorBox, text); }
  function showNotice(text) { show(noticeBox, text); }

  function setState(next) {
    state = next;
    document.body.dataset.state = next;
    var busy = next !== 'idle';
    accountInput.readOnly = busy;
    passInput.readOnly = busy;
    button.disabled = busy;
    buttonLabel.textContent = next === 'connecting' ? '연결 중' : 'VPN 접속';
    loginBox.hidden = next === 'connected';
    sessionBox.hidden = next !== 'connected';
    termWrap.hidden = next !== 'connected';
  }

  function resetStages() {
    lastFailure = null;
    Array.prototype.forEach.call(stagesBox.children, function (li) {
      li.removeAttribute('data-status');
      li.querySelector('.st-status').textContent = '';
      li.querySelector('.st-text').textContent = '';
    });
  }

  function setStage(stage, status, text, detail, note) {
    var li = stagesBox.querySelector('li[data-stage="' + stage + '"]');
    if (!li) { return; }
    stagesBox.hidden = false;
    li.setAttribute('data-status', status);
    li.querySelector('.st-status').textContent = STATUS_TEXT[status] || '';
    var parts = [];
    if (text) { parts.push(text); }
    if (detail) { parts.push(detail); }
    if (note) { parts.push(note); }
    li.querySelector('.st-text').textContent = parts.join(' · ');
  }

  function api(method, path, body) {
    var headers = { 'X-Aegis-Token': token };
    if (body) { headers['Content-Type'] = 'application/octet-stream'; }
    return fetch(path, {
      method: method, headers: headers, body: body || undefined,
      credentials: 'same-origin', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer'
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        return { status: res.status, data: data || {} };
      });
    });
  }

  // 로그인 본문: [계정 길이 2바이트][계정][키 암호 길이 2바이트][키 암호]. 이 두 값만 보낸다.
  function encodeLogin(account, passphrase) {
    var a = encoder.encode(account);
    var p = encoder.encode(passphrase);
    if (a.length > 65535 || p.length > 65535) { p.fill(0); return null; }
    var body = new Uint8Array(4 + a.length + p.length);
    var view = new DataView(body.buffer);
    view.setUint16(0, a.length);
    body.set(a, 2);
    view.setUint16(2 + a.length, p.length);
    body.set(p, 4 + a.length);
    p.fill(0);
    return body;
  }

  /* ---------- 터미널 ---------- */

  function sendSize() {
    if (ws && ws.readyState === 1 && term) {
      ws.send(JSON.stringify({ type: 'resize', rows: term.rows, cols: term.cols }));
    }
  }

  function sendBytes(bytes) {
    if (ws && ws.readyState === 1 && state === 'connected') { ws.send(bytes); }
  }

  function fitNow() {
    if (!term || !fit) { return; }
    try { fit.fit(); } catch (e) { /* 크기를 잴 수 없는 순간은 넘어간다 */ }
    sendSize();
  }

  function openTerminal() {
    closeTerminal();
    term = new Terminal({
      cursorBlink: true,
      fontSize: 14,
      fontFamily: '"Cascadia Mono", Consolas, "D2Coding", "DejaVu Sans Mono", "Noto Sans Mono CJK KR", monospace',
      scrollback: 4000,
      linkHandler: { activate: function () { /* 터미널 출력에 든 링크로 화면을 옮기지 않는다 */ } },
      theme: { background: '#081627', foreground: '#e6edf5', cursor: '#e06a1f', selectionBackground: '#1b4170' }
    });
    fit = new FitAddon.FitAddon();
    term.loadAddon(fit);
    term.open(termBox);
    term.onData(function (data) { sendBytes(encoder.encode(data)); });      // 한글 등은 UTF-8로 보낸다
    term.onBinary(function (data) {
      var bytes = new Uint8Array(data.length);
      for (var i = 0; i < data.length; i += 1) { bytes[i] = data.charCodeAt(i) & 255; }
      sendBytes(bytes);
    });
    term.onResize(sendSize);
    fitNow();
    term.focus();
  }

  function closeTerminal() {
    if (term) { try { term.dispose(); } catch (e) { /* 이미 닫혔다 */ } }
    term = null;
    fit = null;
    termBox.textContent = '';
  }

  /* ---------- 도우미가 보낸 이벤트 ---------- */

  function showConnected(e) {
    setState('connected');
    showError('');
    showNotice('');
    var since = new Date(e.since_epoch * 1000);
    $('since').textContent = two(since.getHours()) + ':' + two(since.getMinutes()) + ':' + two(since.getSeconds()) + ' 연결';
    $('fact-tunnel').textContent = e.tunnel_addr;
    $('fact-server').textContent = e.server;
    $('fact-port').textContent = '· 포트 ' + e.port;
    $('fact-account').textContent = e.account;
    termNote.textContent = '터미널에 입력 없이 ' + e.idle_timeout + '초가 지나면 접속을 끝내고 터널을 내립니다.';
    leaveButton.disabled = false;
    openTerminal();
  }

  function finish(errorText, noticeText) {
    closeTerminal();
    setState('idle');
    showError(errorText || '');
    showNotice(noticeText || '');
    passInput.value = '';
    passInput.focus();
  }

  function onClosed(e) {
    gotClosed = true;
    var tail = ' ' + e.tunnel_text + '.';
    if (e.code === 'login_failed' && lastFailure) {
      var why = STAGE_NAMES[lastFailure.stage] + ' 단계에서 실패했습니다: ' + lastFailure.text;
      if (lastFailure.detail) { why += ' (' + lastFailure.detail + ')'; }
      finish(why + '.' + tail, '');
    } else {
      finish('', e.reason + (e.detail ? ' (' + e.detail + ')' : '') + '.' + tail);
    }
  }

  function onEvent(e) {
    if (!e || typeof e !== 'object') { return; }
    if (e.type === 'stage') {
      setStage(e.stage, e.status, e.text, e.detail, e.note);
      if (e.status === 'fail') { lastFailure = e; }
    } else if (e.type === 'connected') {
      showConnected(e);
    } else if (e.type === 'closed') {
      onClosed(e);
    } else if (e.type === 'error') {
      showError(e.text || '');
    }
  }

  /* ---------- WebSocket ---------- */

  function openSocket() {
    gotClosed = false;
    var scheme = location.protocol === 'https:' ? 'wss://' : 'ws://';
    // 세션 토큰은 주소(질의 문자열)에 싣지 않고 하위 프로토콜 헤더로 보낸다.
    var sock = new WebSocket(scheme + location.host + '/ws', ['aegis-term', 'aegis-token.' + token]);
    sock.binaryType = 'arraybuffer';
    ws = sock;
    sock.onopen = function () { reattach = 0; sendSize(); };
    sock.onmessage = function (ev) {
      if (typeof ev.data === 'string') {
        var parsed = null;
        try { parsed = JSON.parse(ev.data); } catch (err) { parsed = null; }
        onEvent(parsed);
      } else if (term) {
        term.write(new Uint8Array(ev.data));
      }
    };
    sock.onclose = function () {
      if (ws === sock) { ws = null; }
      if (!gotClosed && state !== 'idle') { onSocketLost(); }
    };
  }

  function onSocketLost() {
    api('GET', '/api/state').then(function (r) {
      var d = r.data;
      var mine = r.status === 200 && ((d.mine && d.state !== 'idle') || d.pending);
      if (mine && reattach < MAX_REATTACH) {
        reattach += 1;
        setTimeout(openSocket, 800);
      } else {
        finish('', '도우미와의 연결이 끊겼습니다. 남은 접속은 도우미가 정리합니다.');
      }
    }).catch(function () {
      finish('', '도우미에 닿지 않습니다. 남은 접속은 도우미가 정리합니다.');
    });
  }

  /* ---------- 사용자 동작 ---------- */

  form.addEventListener('submit', function (event) {
    event.preventDefault();
    if (state !== 'idle') { return; }
    var account = accountInput.value;
    var passphrase = passInput.value;
    if (!account || !passphrase) {
      showError('계정과 키 암호를 입력하세요.');
      (account ? passInput : accountInput).focus();
      return;
    }
    var body = encodeLogin(account, passphrase);
    passInput.value = '';              // 읽은 뒤 암호 칸을 비운다
    passphrase = null;
    showError('');
    showNotice('');
    resetStages();
    if (!body) { showError('입력이 너무 깁니다.'); return; }
    setState('connecting');
    setStage('input', 'run', '입력을 확인합니다');
    api('POST', '/api/login', body).then(function (r) {
      body.fill(0);
      if (r.status === 202) {
        reattach = 0;
        openSocket();
      } else if (r.data.stage === 'input') {
        setStage('input', 'fail', r.data.text);
        finish('입력 확인 단계에서 실패했습니다: ' + r.data.text + '. 터널은 올리지 않았습니다.', '');
      } else {
        resetStages();
        finish(r.data.text || ('로그인 요청을 받지 않았습니다(HTTP ' + r.status + ')'), '');
      }
    }).catch(function () {
      body.fill(0);
      resetStages();
      finish('도우미에 닿지 않습니다.', '');
    });
  });

  leaveButton.addEventListener('click', function () {
    leaveButton.disabled = true;
    api('POST', '/api/logout').then(function (r) {
      // 보통은 WebSocket으로 'closed' 이벤트가 먼저 온다. 오지 않았을 때만 이 답으로 마무리한다.
      if (state !== 'idle' && !gotClosed && r.status === 200 && r.data.state === 'idle') {
        gotClosed = true;
        finish('', '접속을 끝냈습니다.' + (r.data.tunnel_text ? ' ' + r.data.tunnel_text + '.' : ''));
      } else if (r.status !== 200) {
        leaveButton.disabled = false;
        showNotice(r.data.text || '연결 끊기 요청을 받지 않았습니다.');
      }
    }).catch(function () { leaveButton.disabled = false; });
  });

  window.addEventListener('resize', function () {
    if (resizeTimer) { clearTimeout(resizeTimer); }
    resizeTimer = setTimeout(fitNow, 120);
  });

  /* ---------- 화면을 열 때: 이 화면이 시작한 접속이 남아 있으면 다시 붙는다 ---------- */

  setState('idle');
  api('GET', '/api/state').then(function (r) {
    var d = r.data;
    if (r.status !== 200) { return; }
    if ((d.mine && d.state !== 'idle') || d.pending) {
      resetStages();
      setState('connecting');
      openSocket();
    } else if (d.state !== 'idle') {
      showNotice('다른 화면에서 접속이 진행 중이거나 연결되어 있습니다. 한 번에 한 접속만 받습니다.');
    }
  }).catch(function () { /* 도우미에 닿지 않으면 입력 화면만 보인다 */ });

  accountInput.focus();
})();
